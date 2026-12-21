'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { execFile } = require('node:child_process');
const { resolve } = require('node:path');
const { promisify } = require('node:util');
const { deflate, inflate } = require('node:zlib');
const { HttpError } = require('./http-utils');
const { readSlice, withFile } = require('./files');

const chunkSize = 16384;
const compress = promisify(deflate);
const decompress = promisify(inflate);
const runEncoder = promisify(execFile);
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const maxImageSize = 0x290000;
const firmwarePath = '/api/sensor-firmware/chunk';
const identifier = (value, digits) => typeof value === 'string' && value.length === digits && !/[^0-9a-f]/.test(value);
const revision = value => typeof value === 'string' && value.length >= 1 && value.length <= 20 && !/[^A-Za-z0-9._-]/.test(value);
const integer = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
const check = (condition, message, status = 400) => { if (!condition) throw new HttpError(status, message); };
const terminal = ['confirmed', 'failed', 'rolled_back', 'cancelled'];
const stages = ['queued', 'downloading', 'staged', 'transferring', 'verified', 'installing', ...terminal];
const faults = ['', 'corrupt_first_chunk', 'unavailable'];
const activationCommitted = stage => stage === 'verified' || stage === 'installing';
const firmwareResult = stage => stage === 'confirmed' || stage === 'rolled_back';
const sensorCounter = value => identifier(value, 16) && value !== '0000000000000000';

function version(value) {
    if (typeof value !== 'string' || /[^0-9.]/.test(value) ||
        !/^(0|[1-9][0-9]{0,4})(\.(0|[1-9][0-9]{0,4})){2}$/.test(value)) return null;
    const parts = value.split('.').map(Number);
    return parts.every(part => part <= 65535) ? parts : null;
}

function newer(target, running) {
    const before = version(running), after = version(target);
    if (!before || !after) return false;
    const difference = after.findIndex((part, i) => part !== before[i]);
    return difference >= 0 && after[difference] > before[difference];
}

function installFirmware(db) {
    db.exec(`
        CREATE TABLE IF NOT EXISTS fuota_releases (
            id TEXT PRIMARY KEY, file TEXT NOT NULL, product INTEGER NOT NULL, hw TEXT NOT NULL,
            profile TEXT NOT NULL, version TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
            UNIQUE(product,hw,profile,version));
        CREATE TABLE IF NOT EXISTS fuota_deflate (
            release TEXT PRIMARY KEY REFERENCES fuota_releases(id),
            sha256 TEXT NOT NULL, size INTEGER NOT NULL, bytes BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS fuota_observed (
            gateway TEXT NOT NULL, device TEXT NOT NULL, generation INTEGER NOT NULL,
            profile TEXT NOT NULL, version TEXT NOT NULL, sensor_counter TEXT, PRIMARY KEY(gateway,device,generation));
        CREATE TABLE IF NOT EXISTS fuota_assignments (
            id TEXT PRIMARY KEY, gateway TEXT NOT NULL, device TEXT NOT NULL, generation INTEGER NOT NULL,
            release TEXT NOT NULL REFERENCES fuota_releases(id), source TEXT NOT NULL,
            stage TEXT NOT NULL, sequence INTEGER NOT NULL DEFAULT 0, report TEXT,
            cancelled INTEGER NOT NULL DEFAULT 0, fault TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS fuota_progress (
            assignment TEXT PRIMARY KEY REFERENCES fuota_assignments(id), stage TEXT NOT NULL, bytes INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS fuota_assignments_gateway ON fuota_assignments(gateway,stage);
        CREATE UNIQUE INDEX IF NOT EXISTS fuota_one_active ON fuota_assignments(gateway,device,generation)
            WHERE stage NOT IN ('confirmed','failed','rolled_back','cancelled');`);
    if (!db.prepare('PRAGMA table_info(fuota_observed)').all().some(column => column.name === 'sensor_counter'))
        db.exec('ALTER TABLE fuota_observed ADD COLUMN sensor_counter TEXT');
}

function createSensorFirmware({ get, all, run, transaction, factory, store }) {
    let encoding = false;
    const approved = gateway => identifier(gateway, 64) && store.device(gateway)?.status === 'approved';
    const active = stage => !terminal.includes(stage);
    const releaseFor = id => get('SELECT * FROM fuota_releases WHERE id=?', id);
    const deflateFor = id => get('SELECT sha256,size FROM fuota_deflate WHERE release=?', id);
    const assignmentFor = id => get('SELECT * FROM fuota_assignments WHERE id=?', id);
    const registered = (gateway, device, generation) => {
        const sensor = factory(device);
        return sensor?.gateway === gateway && sensor.generation === generation && sensor.status === 'authorised' &&
            get('SELECT 1 FROM registrations WHERE gateway=? AND device=? AND generation=?', gateway, device, generation)
            ? sensor : null;
    };
    const compatible = (sensor, observed, release) => sensor && observed && release &&
        sensor.product === release.product && sensor.hardware_revision === release.hw &&
        observed.profile === release.profile && newer(release.version, observed.version);

    async function addRelease(input) {
        check(input?.product === 0x0101 && revision(input.hardware_revision) &&
            version(input.version)?.every(part => part <= 255) &&
            ['direct', 'expander'].includes(input.fuota_profile), 'Invalid radar firmware release');
        check(typeof input.file === 'string' && /^[0-9a-f-]{36}$/.test(input.file), 'Invalid uploaded file ID');
        const file = store.file(input.file);
        check(file && identifier(file.sha256, 64) && integer(file.size, 288, maxImageSize), 'Invalid firmware file');
        const filePath = store.filePath(file.id);
        const image = await withFile(filePath, handle => readSlice(handle, 0, file.size));
        const header = image.subarray(0, 288);
        const field = offset => header.subarray(offset, offset + 32).toString('latin1').split('\0', 1)[0];
        const suffix = '-fuota-' + input.fuota_profile;
        check(header[0] === 0xe9 && header.readUInt16LE(12) === 9 && header.readUInt32LE(32) === 0xabcd5432 &&
            field(80) === 'smarta_radar_sensor' &&
            [input.version + suffix, input.version + '-dev' + suffix].includes(field(48)),
            'ESP application identity, version or FUOTA profile mismatch');
        check(sha256(image) === file.sha256, 'Firmware upload changed', 409);
        const existing = get('SELECT * FROM fuota_releases WHERE product=? AND hw=? AND profile=? AND version=?',
            input.product, input.hardware_revision, input.fuota_profile, input.version);
        check(!existing || existing.sha256 === file.sha256, 'Release already exists with different content', 409);
        if (existing && deflateFor(existing.id)) return existing;
        // Materialise one immutable representation for every indexed download.
        // This keeps chunk boundaries and hashes stable across retries and deployments.
        check(!encoding, 'Another firmware release is being prepared', 409);
        encoding = true;
        let compressed;
        try {
            try {
                ({ stdout: compressed } = await runEncoder('zopfli', ['--zlib', '--i5', '-c', resolve(filePath)], {
                    timeout: 45000, maxBuffer: maxImageSize + 32768, encoding: 'buffer', windowsHide: true
                }));
            } catch (error) {
                // Local Node development can run without the packaged encoder.
                if (error.code !== 'ENOENT') throw new HttpError(503, 'Firmware encoder unavailable');
                compressed = await compress(image, { level: 9, windowBits: 15, memLevel: 6 });
            }
            const verified = await decompress(compressed, { maxOutputLength: file.size });
            check(verified.equals(image), 'Encoded firmware failed verification', 409);
        } finally {
            encoding = false;
        }
        return transaction(() => {
            check(store.file(file.id)?.sha256 === file.sha256, 'Firmware upload changed', 409);
            const { product, version, hardware_revision: hw, fuota_profile: profile } = input;
            const prior = get('SELECT * FROM fuota_releases WHERE product=? AND hw=? AND profile=? AND version=?',
                product, hw, profile, version);
            check(!prior || prior.sha256 === file.sha256, 'Release already exists with different content', 409);
            const id = prior?.id ?? randomBytes(16).toString('hex');
            if (!prior)
                run('INSERT INTO fuota_releases VALUES(?,?,?,?,?,?,?,?)', id, file.id, product, hw, profile, version, file.sha256, file.size);
            if (compressed.length < file.size)
                run('INSERT OR IGNORE INTO fuota_deflate VALUES(?,?,?,?)', id, sha256(compressed), compressed.length, compressed);
            return releaseFor(id);
        });
    }

    function observe(gateway, inventory) {
        if (!identifier(inventory?.device, 12) || !integer(inventory.generation, 1, 0xffffffff)) return;
        const sensor = registered(gateway, inventory.device, inventory.generation);
        if (!sensor || inventory.product !== sensor.product || inventory.hardware_revision !== sensor.hardware_revision ||
            !version(inventory.running_firmware)) return;
        const profile = ['direct', 'expander'].includes(inventory.fuota_profile) ? inventory.fuota_profile : '';
        const counter = sensorCounter(inventory.sensor_status_counter) ? inventory.sensor_status_counter : null;
        run(`INSERT INTO fuota_observed (gateway,device,generation,profile,version,sensor_counter) VALUES(?,?,?,?,?,?)
            ON CONFLICT(gateway,device,generation) DO UPDATE SET profile=excluded.profile,version=excluded.version,
                sensor_counter=excluded.sensor_counter
            WHERE fuota_observed.sensor_counter IS NULL OR excluded.sensor_counter > fuota_observed.sensor_counter`,
            gateway, inventory.device, inventory.generation, profile, inventory.running_firmware, counter);
    }

    function assign(gateway, input) {
        check(approved(gateway), 'Gateway is not authorised', 403);
        check(identifier(input?.device, 12) && integer(input.generation, 1, 0xffffffff) &&
            identifier(input.release, 32) && identifier(input.id, 32) &&
            faults.includes(input.fault ?? ''), 'Invalid firmware assignment');
        const { device, generation } = input;
        const fault = input.fault ?? '';
        const replay = assignmentFor(input.id);
        if (replay) {
            check(replay.gateway === gateway && replay.device === device && replay.generation === generation &&
                replay.release === input.release && replay.fault === fault, 'Firmware assignment ID conflicts', 409);
            return replay;
        }
        const prior = get(`SELECT * FROM fuota_assignments WHERE gateway=? AND device=? AND generation=?
            AND stage NOT IN ('confirmed','failed','rolled_back','cancelled')`, gateway, device, generation);
        check(!prior, 'Sensor already has an active update', 409);
        const sensor = registered(gateway, device, generation);
        const observed = get('SELECT profile,version FROM fuota_observed WHERE gateway=? AND device=? AND generation=?',
            gateway, device, generation);
        const release = releaseFor(input.release);
        check(compatible(sensor, observed, release), 'Firmware is incompatible with the confirmed sensor inventory', 409);
        check(get(`SELECT count(*) AS count FROM fuota_assignments WHERE gateway=?
            AND stage NOT IN ('confirmed','failed','rolled_back','cancelled')`, gateway).count < 16, 'Firmware queue full', 409);
        run(`INSERT INTO fuota_assignments(id,gateway,device,generation,release,source,stage,fault)
            VALUES(?,?,?,?,?,?,'queued',?)`, input.id, gateway, device, generation, release.id, observed.version, fault);
        return assignmentFor(input.id);
    }

    function cancel(gateway, id) {
        const job = identifier(id, 32) && assignmentFor(id);
        check(job && job.gateway === gateway, 'Unknown firmware assignment', 404);
        check(!activationCommitted(job.stage), 'Firmware activation already committed', 409);
        if (active(job.stage)) run('UPDATE fuota_assignments SET cancelled=1 WHERE id=?', id);
        return assignmentFor(id);
    }

    function heartbeat(gateway, input) {
        if (input?.version !== 1) return null;
        let receipt;
        const report = input.report;
        if (identifier(report?.id, 32) && integer(report.sequence, 1, 0xffffffff) && stages.includes(report.stage) &&
            report.stage !== 'queued' && integer(report.bytes, 0, maxImageSize) &&
            (report.running_version == null || version(report.running_version)) &&
            (report.sensor_counter === undefined || (firmwareResult(report.stage) && sensorCounter(report.sensor_counter))) &&
            (report.reason === undefined || (report.stage === 'failed' && ['confirmation_timeout', 'sensor_power'].includes(report.reason)))) {
            const job = assignmentFor(report.id);
            if (job?.gateway === gateway) {
                const release = releaseFor(job.release);
                const encoded = JSON.stringify({ stage: report.stage, bytes: report.bytes,
                    running_version: report.running_version ?? null, reason: report.reason, sensor_counter: report.sensor_counter });
                const lateResult = job.stage === 'failed' &&
                    JSON.parse(job.report)?.reason === 'confirmation_timeout' &&
                    ['confirmed', 'rolled_back', 'failed'].includes(report.stage) && report.reason === undefined;
                if (job.sequence === report.sequence && job.report === encoded) receipt = { id: job.id, sequence: job.sequence };
                else if ((active(job.stage) || lateResult) && report.sequence === job.sequence + 1 && report.bytes <= release.size &&
                    (report.reason !== 'confirmation_timeout' || (['verified', 'installing'].includes(job.stage) && report.bytes === release.size)) &&
                    (report.reason !== 'sensor_power' || ['transferring', 'verified'].includes(job.stage)) &&
                    (!['installing', 'confirmed', 'rolled_back'].includes(report.stage) ||
                        ['verified', 'installing'].includes(job.stage) || lateResult) &&
                    (report.stage !== 'confirmed' || (report.running_version === release.version && report.bytes === release.size)) &&
                    (report.stage !== 'rolled_back' || report.running_version === job.source)) {
                    // A cancellation may cross the activation command while
                    // the Gateway is still reporting earlier phases.
                    const cancelled = activationCommitted(report.stage) ? 0 : job.cancelled;
                    run('UPDATE fuota_assignments SET stage=?,sequence=?,report=?,cancelled=? WHERE id=?',
                        report.stage, report.sequence, encoded, cancelled, job.id);
                    if (report.sensor_counter && registered(gateway, job.device, job.generation)) {
                        run(`UPDATE fuota_observed SET version=?,sensor_counter=?
                            WHERE gateway=? AND device=? AND generation=? AND profile=?
                            AND (sensor_counter IS NULL OR sensor_counter < ?)`,
                            report.running_version, report.sensor_counter, gateway, job.device, job.generation,
                            release.profile, report.sensor_counter);
                    }
                    receipt = { id: job.id, sequence: report.sequence };
                }
            }
        }
        const progress = input.progress;
        if (identifier(progress?.id, 32) && ['downloading', 'transferring'].includes(progress.stage) &&
            integer(progress.bytes, 0, maxImageSize)) {
            const job = assignmentFor(progress.id);
            if (job?.gateway === gateway && active(job.stage) && progress.bytes <= releaseFor(job.release).size)
                run(`INSERT INTO fuota_progress VALUES(?,?,?) ON CONFLICT(assignment) DO UPDATE SET
                    stage=excluded.stage,bytes=excluded.bytes WHERE stage!=excluded.stage OR bytes!=excluded.bytes`,
                    job.id, progress.stage, progress.bytes);
        }
        const jobs = all(`SELECT * FROM fuota_assignments WHERE gateway=?
            AND stage NOT IN ('confirmed','failed','rolled_back','cancelled') ORDER BY rowid LIMIT 4`, gateway);
        return { version: 1, ...(receipt ? { receipt } : {}), assignments: jobs.map(job => {
            const release = releaseFor(job.release);
            const cancelled = Boolean(job.cancelled || !registered(gateway, job.device, job.generation));
            const compressed = input.accept_compression === 'deflate' && deflateFor(job.release);
            return { id: job.id, device: job.device, generation: job.generation, cancelled,
                product: release.product, hardware_revision: release.hw, source_version: job.source, version: release.version,
                fuota_profile: release.profile, size: release.size, sha256: release.sha256,
                chunkSize, chunkCount: Math.ceil(release.size / chunkSize),
                ...(compressed ? { deflate: { version: release.version, size: compressed.size, sha256: compressed.sha256,
                    chunkSize, chunkCount: Math.ceil(compressed.size / chunkSize) } } : {}) };
        }) };
    }

    async function sendChunk(gateway, query, res) {
        const ids = query.getAll('assignment'), indexes = query.getAll('index'), encodings = query.getAll('encoding');
        check(ids.length === 1 && identifier(ids[0], 32) && indexes.length === 1 &&
            /^(0|[1-9][0-9]{0,3})$/.test(indexes[0]) &&
            (!encodings.length || (encodings.length === 1 && encodings[0] === 'deflate')), 'Invalid firmware chunk selector');
        const job = assignmentFor(ids[0]);
        check(approved(gateway) && job?.gateway === gateway && active(job.stage) &&
            registered(gateway, job.device, job.generation), 'Firmware assignment unavailable', 404);
        check(!job.cancelled, 'Firmware assignment cancelled', 410);
        check(job.fault !== 'unavailable', 'Injected sensor firmware outage', 503);
        const release = releaseFor(job.release);
        const representation = encodings.length ? deflateFor(job.release) : release;
        check(representation, 'Firmware representation unavailable', 404);
        const start = Number(indexes[0]) * chunkSize;
        check(start < representation.size, 'Firmware chunk outside image', 416);
        const length = Math.min(chunkSize, representation.size - start);
        const bytes = encodings.length
            ? Buffer.from(get('SELECT substr(bytes,?,?) AS chunk FROM fuota_deflate WHERE release=?', start + 1, length, job.release).chunk)
            : await withFile(store.filePath(release.file), handle => readSlice(handle, start, length));
        const current = assignmentFor(job.id);
        check(approved(gateway) && current && active(current.stage) && registered(gateway, job.device, job.generation),
            'Firmware assignment unavailable', 404);
        check(!current.cancelled, 'Firmware assignment cancelled', 410);
        if (!start && job.fault === 'corrupt_first_chunk') bytes[0] ^= 1;
        res.writeHead(206, { 'content-type': 'application/octet-stream', 'content-length': length,
            'content-range': `bytes ${start}-${start + length - 1}/${representation.size}`, 'cache-control': 'no-store' });
        res.end(bytes);
    }

    return { addRelease, assign, cancel, observe, heartbeat, sendChunk,
        observations: () => all(`SELECT o.gateway, o.device, o.generation, o.profile, o.version
            FROM fuota_observed o JOIN registrations r
                ON r.gateway=o.gateway AND r.device=o.device AND r.generation=o.generation
            WHERE o.profile IN ('direct','expander')`),
        releases: () => all('SELECT * FROM fuota_releases ORDER BY rowid DESC'),
        assignments: gateway => all(`SELECT j.*, r.version, r.size, o.version AS observed_version, p.bytes AS progress_bytes
            FROM fuota_assignments j JOIN fuota_releases r ON r.id=j.release
            LEFT JOIN fuota_observed o ON o.gateway=j.gateway AND o.device=j.device AND o.generation=j.generation
            LEFT JOIN fuota_progress p ON p.assignment=j.id AND p.stage=j.stage
            WHERE j.gateway=? ORDER BY j.rowid DESC LIMIT 100`, gateway).map(row => ({
            ...row, report: row.report ? JSON.parse(row.report) : null
        })),
        references: file => Boolean(get('SELECT 1 FROM fuota_releases WHERE file=?', file)) };
}

module.exports = { createSensorFirmware, firmwarePath, installFirmware };
