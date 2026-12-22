'use strict';

// Opt-in Smarta V2 bench backend. Credentials and exact retry transcripts live
// in a separate durable database and never enter configurable request history.
const { createHmac, hkdfSync, randomBytes, timingSafeEqual } = require('node:crypto');
const { chmodSync } = require('node:fs');
const { join } = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { HttpError, body, parseJSON, sendJSON } = require('./http-utils');
const { install, createRemoteManagement } = require('./remote-management');
const { installFirmware, createSensorFirmware, firmwarePath } = require('./sensor-firmware');
const hex = (value, bytes) => typeof value === 'string' && new RegExp('^[0-9a-f]{' + bytes * 2 + '}$').test(value);
const nonzero = value => /[1-9a-f]/.test(value);
const deviceId = value => hex(value, 6) && nonzero(value) && !(parseInt(value.slice(0, 2), 16) & 1);
const check = (condition, message, status = 400) => { if (!condition) throw new HttpError(status, message); };
const integer = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
const uint32 = value => integer(value, 1, 0xffffffff);
const name = (value, length) => typeof value === 'string' && new RegExp('^[A-Za-z0-9._-]{1,' + length + '}$').test(value);
const randomId = () => randomBytes(16).toString('hex');
const counter = (value, zero = false) => typeof value === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(value) &&
    BigInt(value) <= 0xffffffffffffffffn && (zero || value !== '0');
const decode = row => row && JSON.parse(row.data);

// Byte layout and purpose values are shared with Smarta-Protocol commissioning.cpp.
function transcript(challenge, purpose) {
    return Buffer.concat([Buffer.from('SMARTA/LORA/V2/'), Buffer.from([purpose]), challenge.subarray(2, 8),
        challenge.subarray(24, 28), challenge.subarray(28, 44), challenge.subarray(44, 76),
        challenge.subarray(8, 24), challenge.subarray(76, 92)]);
}
function authenticator(key, challenge, purpose) {
    return createHmac('sha256', Buffer.from(key, 'hex')).update(transcript(challenge, purpose)).digest().subarray(0, 16);
}
function operationalKeys(key, challenge) {
    return Buffer.from(hkdfSync('sha256', Buffer.from(key, 'hex'), challenge.subarray(76), transcript(challenge, 3), 32));
}

function schemaDefinition(input) {
    check(input && input.type === 'schema' && integer(input.product, 1, 65535) && integer(input.schema, 1, 65535), 'Invalid schema identity');
    check(integer(input.length, 1, 33) && Array.isArray(input.fields) && input.fields.length > 0 && input.fields.length <= 16, 'Invalid schema size');
    const occupied = new Set(), ids = new Set();
    const fields = input.fields.map(field => {
        check(field && integer(field.id, 1, 65535) && !ids.has(field.id) && integer(field.kind, 0, 2) && integer(field.unit, 0, 65535), 'Invalid schema field identity');
        check(integer(field.bit, 0, 263) && integer(field.bits, 1, 32) && field.bit + field.bits <= input.length * 8 &&
            integer(field.order, 0, 1) && integer(field.signed, 0, 1), 'Invalid schema field layout');
        check(field.order === 0 || (field.bit % 8 === 0 && field.bits % 8 === 0), 'Big-endian fields must be byte-aligned');
        check(integer(field.scale, -2147483648, 2147483647) && field.scale !== 0 && integer(field.offset, -2147483648, 2147483647) &&
            integer(field.divisor, 1, 0xffffffff) && Number.isFinite(field.min) && Number.isFinite(field.max) && field.min <= field.max, 'Invalid schema field conversion');
        const unavailable = field.unavailable ?? null;
        check(unavailable === null || integer(unavailable, 0, 2 ** field.bits - 1), 'Invalid unavailable value');
        if (field.kind) check(field.unit === 0 && field.bits === 1 && field.signed === 0 && field.scale === 1 &&
            field.offset === 0 && field.divisor === 1 && field.min === 0 && field.max === 1 && unavailable === null, 'Invalid Boolean/fault field');
        ids.add(field.id);
        for (let bit = field.bit; bit < field.bit + field.bits; bit++) { check(!occupied.has(bit), 'Overlapping schema fields'); occupied.add(bit); }
        return Object.fromEntries(['id','kind','unit','bit','bits','order','signed','scale','offset','divisor','min','max'].map(key => [key, field[key]]).concat([['unavailable', unavailable]]));
    });
    return { type: 'schema', product: input.product, schema: input.schema, length: input.length, fields };
}

function createSensorService(store, config) {
    const path = join(config.dataDir, 'sensors.sqlite');
    const db = new DatabaseSync(path, { timeout: 5000 });
    chmodSync(path, 0o600);
    if (db.prepare('PRAGMA user_version').get().user_version > 1) { db.close(); throw new Error('Sensor database is newer than this application'); }
    db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON;
        CREATE TABLE IF NOT EXISTS sensor_settings (id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL);
        INSERT OR IGNORE INTO sensor_settings VALUES(1,0);
        CREATE TABLE IF NOT EXISTS factory (device TEXT PRIMARY KEY, serial TEXT UNIQUE NOT NULL, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS schemas (product INTEGER, version INTEGER, data TEXT NOT NULL, PRIMARY KEY(product,version));
        CREATE TABLE IF NOT EXISTS attempts (device TEXT, nonce TEXT, gateway TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY(device,nonce));
        CREATE TABLE IF NOT EXISTS operations (sequence INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL, gateway TEXT NOT NULL, state TEXT NOT NULL, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS registrations (device TEXT, generation INTEGER, gateway TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY(device,generation));
        CREATE TABLE IF NOT EXISTS readings (device TEXT, generation INTEGER, counter TEXT, gateway TEXT NOT NULL, data TEXT NOT NULL, received TEXT NOT NULL, PRIMARY KEY(device,generation,counter));
        CREATE TABLE IF NOT EXISTS gateway_state (gateway TEXT PRIMARY KEY, data TEXT NOT NULL);`);
    const get = (sql, ...args) => db.prepare(sql).get(...args);
    const all = (sql, ...args) => db.prepare(sql).all(...args);
    const run = (sql, ...args) => db.prepare(sql).run(...args);
    function transaction(operation) {
        db.exec('BEGIN IMMEDIATE');
        try { const result = operation(); db.exec('COMMIT'); return result; }
        catch (error) { db.exec('ROLLBACK'); throw error; }
    }
    // Management only adds tables. Keep the existing sensor schema readable
    // if the previous portal image is restored with the same database.
    transaction(() => { install(db); installFirmware(db); db.exec('PRAGMA user_version=1'); });
    const factory = id => decode(get('SELECT data FROM factory WHERE device=?', id));
    const remote = createRemoteManagement({ get, all, run, factory, approved: id => store.device(id)?.status === 'approved' });
    const firmware = createSensorFirmware({ get, all, run, transaction, factory, store });
    const saveFactory = item => run('UPDATE factory SET data=? WHERE device=?', JSON.stringify(item), item.device);
    const enabled = () => Boolean(get('SELECT enabled FROM sensor_settings WHERE id=1').enabled);
    function enqueue(gateway, value) {
        const operation = { ...value, id: randomId() };
        check(get("SELECT count(*) AS count FROM operations WHERE state='pending'").count < 1000, 'Operation queue full', 503);
        run("INSERT INTO operations(id,gateway,state,data) VALUES(?,?,'pending',?)", operation.id, gateway, JSON.stringify(operation));
        return operation;
    }
    const next = gateway => decode(get("SELECT data FROM operations WHERE gateway=? AND state='pending' ORDER BY sequence LIMIT 1", gateway));
    function reserve(id, input) {
        check(input && deviceId(id) && input.device === id && name(input.serial, 40) && integer(input.product, 1, 65535) && name(input.hardware_revision, 20), 'Invalid manufacturing tuple');
        check(hex(input.candidate_key, 16) && nonzero(input.candidate_key), 'Invalid candidate key');
        return transaction(() => {
            let item = factory(id);
            if (item) check(item.serial === input.serial && item.product === input.product && item.hardware_revision === input.hardware_revision, 'Factory tuple conflict', 409);
            else {
                check(!get('SELECT device FROM factory WHERE serial=?', input.serial), 'Factory serial conflict', 409);
                check(get('SELECT count(*) AS count FROM factory').count < 1000, 'Factory registry full', 503);
                item = { device: id, serial: input.serial, product: input.product, hardware_revision: input.hardware_revision,
                    factory_key: input.candidate_key, state: 'reserved', generation: 0, status: 'unassigned' };
                run('INSERT INTO factory VALUES(?,?,?)', id, item.serial, JSON.stringify(item));
            }
            return Object.fromEntries(['device','serial','product','hardware_revision','factory_key','state'].map(key => [key, item[key]]));
        });
    }
    function complete(id, input) {
        return transaction(() => {
            const item = factory(id);
            check(item && input && ['device','serial','product','hardware_revision'].every(key => input[key] === item[key]), 'Factory tuple conflict', 409);
            item.state = 'registered'; saveFactory(item);
            return { device: id, state: item.state };
        });
    }
    function putSchema(input) {
        const schema = schemaDefinition(input);
        return transaction(() => {
            const previous = decode(get('SELECT data FROM schemas WHERE product=? AND version=?', schema.product, schema.schema));
            check(!previous || JSON.stringify(previous) === JSON.stringify(schema), 'Schema is immutable', 409);
            if (!previous) {
                check(get('SELECT count(*) AS count FROM schemas').count < 128, 'Schema registry full', 503);
                const definitions = all('SELECT data FROM schemas').map(decode).flatMap(item => item.fields);
                for (const field of schema.fields) check(!definitions.some(other => other.id === field.id &&
                    (other.kind !== field.kind || other.unit !== field.unit)), 'Measurement ID conflicts with the admitted registry', 409);
                run('INSERT INTO schemas VALUES(?,?,?)', schema.product, schema.schema, JSON.stringify(schema));
            }
            return schema;
        });
    }
    function assign(id, input) {
        check(input && hex(input.gateway, 32) && store.device(input.gateway)?.status === 'approved', 'An approved Gateway is required');
        check(typeof input.asset === 'string' && input.asset.trim().length > 0 && input.asset.length <= 80 && !/[\x00-\x1f\x7f]/.test(input.asset), 'Invalid asset name');
        return transaction(() => {
            const item = factory(id);
            check(item?.state === 'registered', 'Complete factory registration first', 409);
            check(!item.gateway || item.gateway === input.gateway, 'Gateway reassignment requires a separate decommissioning workflow', 409);
            const schema = decode(get('SELECT data FROM schemas WHERE product=? AND version=?', item.product, input.schema));
            check(schema, 'Admit the product schema first', 409);
            check(!item.asset || item.asset === input.asset.trim(), 'Existing asset binding cannot be silently changed', 409);
            const repeated = item.status === 'authorised' && item.schema === input.schema;
            item.gateway = input.gateway; item.asset = input.asset.trim(); item.schema = input.schema;
            item.binding ||= randomId(); item.status = 'authorised'; saveFactory(item);
            if (!repeated) enqueue(item.gateway, schema);
            return publicFactory(item);
        });
    }
    function revoke(id) {
        return transaction(() => {
            const item = factory(id);
            check(item?.gateway, 'Sensor has no Gateway assignment', 409);
            if (item.status !== 'revoked') {
                check(item.generation < 0xffffffff, 'Generation exhausted', 409);
                item.generation++; item.status = 'revoked'; saveFactory(item);
                run('DELETE FROM attempts WHERE device=?', id);
                // Cancel undelivered authorisations before queuing revocation.
                for (const row of all("SELECT id,data FROM operations WHERE gateway=? AND state='pending'", item.gateway)) {
                    if (JSON.parse(row.data).device === id) run("UPDATE operations SET state='cancelled' WHERE id=?", row.id);
                }
                enqueue(item.gateway, { type: 'remove', device: id, generation: item.generation });
            }
            return publicFactory(item);
        });
    }
    function pair(gateway, pairing) {
        check(pairing && ['lora','ble'].includes(pairing.route) && hex(pairing.window, 16) && nonzero(pairing.window) &&
            typeof pairing.message === 'string' && /^(?:[0-9a-f]{2}){24,92}$/.test(pairing.message), 'Invalid pairing envelope');
        const reply = { route: pairing.route, window: pairing.window, decision: 'reject' };
        const message = Buffer.from(pairing.message, 'hex');
        if (message[0] !== 0x2e || !((message[1] === 1 && message.length === 24) || (message[1] === 3 && message.length === 40))) return { reply };
        const id = message.subarray(2, 8).toString('hex'), nonce = message.subarray(8, 24).toString('hex');
        const item = factory(id);
        if (!deviceId(id) || !nonzero(nonce) || item?.state !== 'registered') return { reply };
        const automatic = pairing.route === 'lora' && item.status === 'unassigned' && !item.gateway;
        if (!automatic && (item.status !== 'authorised' || item.gateway !== gateway)) return { reply };
        let attempt = decode(get('SELECT data FROM attempts WHERE device=? AND nonce=? AND gateway=?', id, nonce, gateway));
        const nextGeneration = item.generation + Number(automatic);
        if (attempt && (attempt.generation !== nextGeneration || Date.now() > attempt.expires)) return { reply };
        if (!attempt && message[1] === 1) {
            check(item.generation < 0xffffffff, 'Generation exhausted', 409);
            let automaticSchema;
            if (automatic) {
                // A hello names the factory device, but carries no schema version.
                const schemas = all('SELECT version FROM schemas WHERE product=? LIMIT 2', item.product);
                if (schemas.length !== 1) return { reply };
                automaticSchema = schemas[0].version;
            } else {
                item.generation++;
                saveFactory(item);
            }
            const generation = automatic ? nextGeneration : item.generation;
            const challenge = Buffer.alloc(92); message.copy(challenge); challenge[1] = 2;
            challenge.writeUInt32BE(generation, 24); randomBytes(16).copy(challenge, 28);
            Buffer.from(gateway, 'hex').copy(challenge, 44); randomBytes(16).copy(challenge, 76);
            attempt = { challenge: challenge.toString('hex'), generation, expires: Date.now() + 10 * 60000, automaticSchema };
            run('DELETE FROM attempts WHERE device=?', id);
            run('INSERT INTO attempts VALUES(?,?,?,?)', id, nonce, gateway, JSON.stringify(attempt));
        }
        if (!attempt) return { reply };
        delete reply.decision;
        if (message[1] === 1) { reply.message = attempt.challenge; return { reply }; }
        const challenge = Buffer.from(attempt.challenge, 'hex');
        if (!timingSafeEqual(message.subarray(24), authenticator(item.factory_key, challenge, 1))) return { reply: { ...reply, decision: 'reject' } };
        if (!attempt.operation) {
            if (automatic) {
                if (!attempt.automaticSchema) return { reply: { ...reply, decision: 'reject' } };
                // Commit the first asset binding only after the factory proof. Queue
                // its schema before the pair operation so the first reading can decode.
                item.gateway = gateway; item.asset = item.serial; item.binding = randomId();
                item.schema = attempt.automaticSchema; item.status = 'authorised'; item.generation = attempt.generation;
                saveFactory(item);
                enqueue(gateway, decode(get('SELECT data FROM schemas WHERE product=? AND version=?', item.product, item.schema)));
            }
            const keys = operationalKeys(item.factory_key, challenge);
            attempt.operation = enqueue(gateway, { type: 'pair', device: id, generation: item.generation, product: item.product,
                binding: item.binding, uplink: keys.subarray(0, 16).toString('hex'), downlink: keys.subarray(16).toString('hex') });
            const grant = Buffer.concat([message.subarray(0, 24), authenticator(item.factory_key, challenge, 2)]); grant[1] = 4;
            attempt.grant = grant.toString('hex');
            // Once granted, exact retries remain available until superseded or revoked.
            attempt.expires = Number.MAX_SAFE_INTEGER;
            run('UPDATE attempts SET data=? WHERE device=? AND nonce=?', JSON.stringify(attempt), id, nonce);
            run('INSERT INTO registrations VALUES(?,?,?,?)', id, item.generation, gateway,
                JSON.stringify({ binding: item.binding, product: item.product, schema: item.schema }));
            enqueue(gateway, { type: 'sensor_profile', device: id, generation: item.generation, revision: 1,
                serial: item.serial, hardware_revision: item.hardware_revision, default_interval_s: 3600, maximum_interval_s: 3600, requested_configuration: 0 });
        }
        return { reply: { ...reply, message: attempt.grant }, operation: attempt.operation };
    }
    function heartbeat(gateway, input, envelope = {}) {
        check(hex(gateway, 32) && store.device(gateway)?.status === 'approved', 'Gateway is not authorised', 403);
        check(input && input.version === 1, 'Unsupported sensor sync version');
        return transaction(() => {
            if (input.result) {
                check(hex(input.result.id, 16) && ['applied','duplicate','unknown','rejected','stale','conflict','full','storage','crypto','quota'].includes(input.result.state), 'Invalid operation result');
                const operation = decode(get('SELECT data FROM operations WHERE id=? AND gateway=?', input.result.id, gateway));
                if (operation && (['applied','duplicate'].includes(input.result.state) || (operation.type === 'remove' && input.result.state === 'unknown')))
                    run("UPDATE operations SET state='applied' WHERE id=?", input.result.id);
            }
            run('INSERT INTO gateway_state VALUES(?,?) ON CONFLICT(gateway) DO UPDATE SET data=excluded.data', gateway,
                JSON.stringify({ seen: new Date().toISOString(), result: input.result ?? null, registrations: input.registrations ?? [], telemetry_queue: input.telemetry_queue ?? null }));
            const sync = { version: 1 };
            if (input.schema_needed) {
                const wanted = input.schema_needed;
                const schema = decode(get('SELECT data FROM schemas WHERE product=? AND version=?', wanted.product ?? 0, wanted.schema ?? 0));
                // Only distribute a schema belonging to this Gateway's assigned sensors.
                const permitted = all('SELECT data FROM factory').map(decode).some(item => item.gateway === gateway && item.product === wanted.product && item.schema === wanted.schema);
                if (schema && permitted && !all("SELECT data FROM operations WHERE gateway=? AND state='pending'", gateway).map(decode)
                    .some(op => op.type === 'schema' && op.product === schema.product && op.schema === schema.schema)) enqueue(gateway, schema);
            }
            const paired = input.pairing ? pair(gateway, input.pairing) : null;
            const operation = next(gateway);
            if (operation) sync.operation = operation;
            if (paired) {
                // A grant and its matching pair operation must arrive together;
                // finish older queued changes before delivering this grant.
                const alreadyApplied = paired.operation && get('SELECT state FROM operations WHERE id=?', paired.operation.id)?.state === 'applied';
                if (!paired.operation || !operation || operation.id === paired.operation.id || alreadyApplied) {
                    sync.pairing = paired.reply;
                    if (paired.operation) sync.operation = paired.operation;
                }
            }
            const base = { received: true, heartbeat_interval_seconds: 30, sensor_sync: sync };
            const extension = remote.heartbeat(gateway, envelope);
            const response = { ...base, ...extension };
            firmware.observe(gateway, input.inventory);
            const fuota = firmware.heartbeat(gateway, envelope.sensor_firmware);
            if (fuota) response.sensor_firmware = fuota;
            // Firmware discovery is repeatable. Yield space to commissioning
            // and management before dropping their operations from this reply.
            while (fuota?.assignments?.length && Buffer.byteLength(JSON.stringify(response)) > 4096) fuota.assignments.pop();
            if (fuota && Buffer.byteLength(JSON.stringify(response)) > 4096) delete response.sensor_firmware;
            // Keep commissioning grants and result receipts ahead of the command queue.
            while (extension.commands?.length && Buffer.byteLength(JSON.stringify(response)) > 4096) extension.commands.pop();
            return Buffer.byteLength(JSON.stringify(response)) <= 4096 ? response : base;
        });
    }
    function telemetry(gateway, input) {
        if (input?.kind === 'fault') return transaction(() => remote.faultEvent(gateway, input));
        if (input?.kind === 'fault_state') return transaction(() => remote.faultState(gateway, input));
        if (input && Object.hasOwn(input, 'gateway')) return transaction(() => remote.telemetry(gateway, input));
        check(input && input.version === 1 && counter(input.data_loss_total, true) && Array.isArray(input.records) && input.records.length > 0 && input.records.length <= 2, 'Invalid telemetry envelope');
        return transaction(() => {
            check(store.device(gateway)?.status === 'approved', 'Gateway is not authorised', 403);
            const receipts = input.records.map(record => {
                check(record && deviceId(record.device) && uint32(record.generation) && counter(record.counter), 'Invalid telemetry identity/counter');
                const registration = decode(get('SELECT data FROM registrations WHERE device=? AND generation=? AND gateway=?', record.device, record.generation, gateway));
                check(registration && record.binding === registration.binding && record.product === registration.product && record.schema === registration.schema, 'Telemetry attribution is not authorised', 403);
                check(integer(record.rssi_dbm, -32768, 32767) && (record.observed_utc === null || integer(record.observed_utc, 0, Number.MAX_SAFE_INTEGER)) &&
                    ['decoded','invalid_payload'].includes(record.status) && Array.isArray(record.fields), 'Invalid telemetry record');
                const schema = decode(get('SELECT data FROM schemas WHERE product=? AND version=?', record.product, record.schema));
                check(schema && record.fields.length === (record.status === 'decoded' ? schema.fields.length : 0), 'Invalid telemetry field count');
                const seen = new Set();
                for (const field of record.fields) {
                    const definition = schema.fields.find(item => item.id === field.id);
                    check(definition && !seen.has(field.id) && field.kind === definition.kind && field.unit === definition.unit && integer(field.quality, 0, 2) &&
                        (field.quality === 1 ? field.value === null : Number.isFinite(field.value)), 'Invalid telemetry field');
                    if (field.quality === 0) check(field.value >= definition.min && field.value <= definition.max, 'Invalid telemetry value');
                    seen.add(field.id);
                }
                // Canonicalise field/property order so semantically identical retries match.
                const canonical = JSON.stringify({ ...Object.fromEntries(['device','generation','counter','binding','product','schema','rssi_dbm','observed_utc','status'].map(key => [key, record[key]])),
                    fields: [...record.fields].sort((a,b) => a.id-b.id).map(field =>
                        Object.fromEntries(['id','kind','unit','quality','value'].map(key => [key, field[key]]))) });
                const old = get('SELECT data FROM readings WHERE device=? AND generation=? AND counter=?', record.device, record.generation, record.counter);
                check(!old || old.data === canonical, 'Telemetry receipt conflict', 409);
                if (!old) {
                    check(get('SELECT count(*) AS count FROM readings').count < 100000, 'Telemetry retention capacity reached', 503);
                    run('INSERT INTO readings VALUES(?,?,?,?,?,?)', record.device, record.generation, record.counter, gateway, canonical, new Date().toISOString());
                }
                return { device: record.device, generation: record.generation, counter: record.counter };
            });
            return { version: 1, receipts };
        });
    }
    function publicFactory(item) { const { factory_key, ...visible } = item; return visible; }
    function view() {
        const key = item => [item.gateway, item.device, item.generation].join('/');
        const observations = new Map(firmware.observations().map(item => [key(item), item]));
        const sensors = all('SELECT data FROM factory ORDER BY serial').map(decode).map(publicFactory).map(sensor => {
            const observed = sensor.status === 'authorised' && observations.get(key(sensor));
            return observed ? { ...sensor, firmware: { version: observed.version, profile: observed.profile } } : sensor;
        });
        return { enabled: enabled(), remote_enabled: remote.enabled(), sensors,
            schemas: all('SELECT data FROM schemas ORDER BY product,version').map(decode),
            operations: all('SELECT id,gateway,state,data FROM operations ORDER BY sequence DESC LIMIT 100').map(row => {
                const operation = JSON.parse(row.data); return { id: row.id, gateway: row.gateway, state: row.state, type: operation.type, device: operation.device ?? null };
            }), gateways: all('SELECT gateway,data FROM gateway_state').map(row => ({ gateway: row.gateway, ...JSON.parse(row.data) })),
            readings: all('SELECT data,received,gateway FROM readings ORDER BY rowid DESC LIMIT 50').map(row => {
                return { ...JSON.parse(row.data), received: row.received, gateway: row.gateway };
            }) };
    }
    const handles = path => [firmwarePath, '/api/command-results'].includes(path.toLowerCase()) ||
        path.split('/')[2]?.toLowerCase() === 'factory' || (enabled() && ['/api/heartbeat','/api/telemetry'].includes(path));
    const requestLimit = Math.min(config.requestBytes ?? 65536, 65536);
    async function handle(req, res, target, credentials) {
        try {
            check(enabled(), 'Enable Smarta sensor commissioning in the admin console first', 409);
            if (target.path.toLowerCase() === firmwarePath) {
                check(credentials.device, 'An authenticated Gateway token is required', 403);
                check(req.method === 'GET', 'Method not allowed', 405);
                await firmware.sendChunk(credentials.device.id, target.query, res);
                return;
            }
            const manufacturing = /^\/api\/factory\/sensors\/([0-9a-f]{12})(\/completion)?$/.exec(target.path);
            if (manufacturing) check(credentials.key, 'Factory API requires the deployment API key', 403);
            else check(credentials.device && ['/api/heartbeat','/api/telemetry','/api/command-results'].includes(target.path), 'An authenticated Gateway token is required', 403);
            check(req.method === (manufacturing ? 'PUT' : 'POST'), 'Method not allowed', 405);
            check(/^application\/json(?:;|$)/i.test(req.headers['content-type'] || ''), 'Expected application/json', 415);
            check(!(Number(req.headers['content-length']) > requestLimit), 'Request too large', 413);
            if (req.headers.expect?.toLowerCase() === '100-continue') res.writeContinue();
            const input = parseJSON((await body(req, requestLimit)).toString('utf8'));
            check(input && typeof input === 'object' && !Array.isArray(input), 'Invalid JSON object');
            let result;
            if (manufacturing) result = manufacturing[2] ? complete(manufacturing[1], input) : reserve(manufacturing[1], input);
            else if (target.path === '/api/telemetry') result = telemetry(credentials.device.id, input);
            else if (target.path === '/api/command-results') result = transaction(() => remote.results(credentials.device.id, input));
            else result = heartbeat(credentials.device.id, input.sensor_sync ?? { version: 1 }, input);
            sendJSON(res, 200, result);
        } catch (error) {
            // Never include raw request/response data or native database errors.
            if (!res.headersSent) { if (!req.complete || error.status === 413) res.setHeader('connection', 'close');
                sendJSON(res, error instanceof HttpError ? error.status : 500, { error: error instanceof HttpError ? error.message : 'Sensor service failed' }); }
        }
    }
    return { reserve, complete, putSchema, assign, revoke, heartbeat, telemetry, view, enabled, handles, handle,
        firmware: { addRelease: firmware.addRelease, releases: firmware.releases, assignments: firmware.assignments,
            references: firmware.references, assign: (gateway, input) => transaction(() => firmware.assign(gateway, input)),
            cancel: firmware.cancel },
        remote: { view: remote.view, setEnabled: remote.setEnabled, setFirmware: remote.setFirmware,
            enqueue: (gateway, input) => transaction(() => remote.enqueue(gateway, input)),
            results: (gateway, input) => transaction(() => remote.results(gateway, input)) },
        setEnabled: value => { check(typeof value === 'boolean', 'Enabled must be Boolean'); run('UPDATE sensor_settings SET enabled=? WHERE id=1', Number(value)); return { enabled: value }; },
        close: () => db.close() };
}

module.exports = { createSensorService, schemaDefinition, authenticator, operationalKeys };
