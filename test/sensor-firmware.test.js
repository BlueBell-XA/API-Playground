'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { mkdtemp, rm, writeFile } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { test } = require('node:test');
const { inflateSync } = require('node:zlib');
const { createSensorFirmware, installFirmware } = require('../src/sensor-firmware');

test('sensor firmware compatibility, indexed delivery, fault injection and exact receipts', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'playground-fuota-'));
    t.after(() => rm(dir, { force: true, recursive: true }));
    const db = new DatabaseSync(':memory:');
    t.after(() => db.close());
    db.exec('CREATE TABLE registrations(gateway TEXT, device TEXT, generation INTEGER)');
    db.exec(`CREATE TABLE fuota_observed (gateway TEXT, device TEXT, generation INTEGER, profile TEXT, version TEXT,
        PRIMARY KEY(gateway,device,generation))`);
    installFirmware(db);
    const gateway = '01'.repeat(32), otherGateway = '02'.repeat(32);
    const device = '02aabbccddee', generation = 9;
    db.prepare('INSERT INTO registrations VALUES(?,?,?)').run(gateway, device, generation);
    const sensor = { gateway, device, generation, status: 'authorised', product: 257, hardware_revision: 'A1' };
    const sensors = new Map([[device, sensor]]);
    const image = Buffer.alloc(17000, 0x4c);
    image[0] = 0xe9;
    image.writeUInt16LE(9, 12);
    image.writeUInt32LE(0xabcd5432, 32);
    image.fill(0, 48, 112);
    image.write('0.3.1-dev-fuota-direct', 48);
    image.write('smarta_radar_sensor', 80);
    const file = { id: '3f795ef6-0474-4de1-b00d-f21d221d4f96', size: image.length,
        sha256: createHash('sha256').update(image).digest('hex') };
    const path = join(dir, file.id);
    await writeFile(path, image);
    const service = createSensorFirmware({
        get: (sql, ...args) => db.prepare(sql).get(...args),
        all: (sql, ...args) => db.prepare(sql).all(...args),
        run: (sql, ...args) => db.prepare(sql).run(...args),
        transaction(operation) {
            db.exec('BEGIN IMMEDIATE');
            try { const result = operation(); db.exec('COMMIT'); return result; }
            catch (error) { db.exec('ROLLBACK'); throw error; }
        },
        factory: id => sensors.get(id),
        store: { file: id => id === file.id ? file : null, filePath: () => path,
            device: id => [gateway, otherGateway].includes(id) ? { status: 'approved' } : null }
    });
    const releaseInput = { file: file.id, product: 257, hardware_revision: 'A1', version: '0.3.1', fuota_profile: 'direct' };
    const release = await service.addRelease(releaseInput);
    assert.equal((await service.addRelease(releaseInput)).id, release.id);
    assert.equal(service.references(file.id), true);
    await assert.rejects(service.addRelease({ ...releaseInput, fuota_profile: 'expander' }), { status: 400 });
    await assert.rejects(service.addRelease({ ...releaseInput, version: '0.3.2' }), { status: 400 });

    const id = 'aa'.repeat(16);
    const input = { id, device, generation, release: release.id };
    const inventory = { device, generation, product: 257, hardware_revision: 'A1', running_firmware: '0.3.0' };
    service.observe(gateway, inventory);
    assert.throws(() => service.assign(gateway, input), { status: 409 });
    service.observe(gateway, { ...inventory, fuota_profile: 'expander' });
    assert.throws(() => service.assign(gateway, input), { status: 409 });
    service.observe(gateway, { ...inventory, fuota_profile: 'direct' });
    assert.deepEqual(service.observations().map(({ gateway: owner, device: observed, generation: gen, profile, version }) =>
        [owner, observed, gen, profile, version]), [[gateway, device, generation, 'direct', '0.3.0']]);
    assert.throws(() => service.assign(otherGateway, input), { status: 409 });
    assert.equal(service.assign(gateway, input).stage, 'queued');
    assert.equal(service.assign(gateway, input).id, id);
    assert.throws(() => service.assign(gateway, { ...input, id: 'ab'.repeat(16) }), { status: 409 });
    assert.equal(service.heartbeat(gateway, {}), null);
    const heartbeat = (report, owner = gateway) => service.heartbeat(owner, { version: 1, report });
    assert.deepEqual(heartbeat().assignments.map(item => [item.id, item.source_version, item.chunkCount]), [[id, '0.3.0', 2]]);
    assert.deepEqual(heartbeat(null, otherGateway).assignments, []);

    let response;
    const sink = { writeHead(status, headers) { response = { status, headers }; }, end(bytes) { response.bytes = bytes; } };
    const query = (assignment, index) => new URLSearchParams({ assignment, index });
    const encodedQuery = assignment => new URLSearchParams({ assignment, index: 0, encoding: 'deflate' });
    assert.equal(heartbeat().assignments[0].deflate, undefined);
    const negotiated = service.heartbeat(gateway, { version: 1, accept_compression: 'deflate' }).assignments[0];
    assert.equal(negotiated.sha256, file.sha256);
    await assert.rejects(service.sendChunk(otherGateway, encodedQuery(id), sink), { status: 404 });
    await service.sendChunk(gateway, encodedQuery(id), sink);
    assert.equal(response.headers['content-range'], `bytes 0-${negotiated.deflate.size - 1}/${negotiated.deflate.size}`);
    assert.equal(createHash('sha256').update(response.bytes).digest('hex'), negotiated.deflate.sha256);
    assert.deepEqual(inflateSync(response.bytes), image);
    await assert.rejects(service.sendChunk(otherGateway, query(id, 0), sink), { status: 404 });
    await service.sendChunk(gateway, query(id, 1), sink);
    assert.equal(response.status, 206);
    assert.equal(response.headers['content-range'], 'bytes 16384-16999/17000');
    assert.deepEqual(response.bytes, image.subarray(16384));
    await assert.rejects(service.sendChunk(gateway, query(id, 2), sink), { status: 416 });

    const report = { id, sequence: 3, stage: 'confirmed', bytes: image.length, running_version: '0.3.0' };
    assert.equal(heartbeat(report).receipt, undefined);
    const timeout = { id, sequence: 2, stage: 'failed', bytes: image.length, reason: 'confirmation_timeout' };
    assert.equal(heartbeat({ ...timeout, sequence: 1 }).receipt, undefined);
    assert.deepEqual(heartbeat({ id, sequence: 1, stage: 'verified', bytes: image.length }).receipt, { id, sequence: 1 });
    assert.deepEqual(heartbeat(timeout).receipt, { id, sequence: 2 });
    assert.deepEqual(heartbeat(timeout).receipt, { id, sequence: 2 });
    assert.equal(heartbeat(report).receipt, undefined);
    report.running_version = '0.3.1';
    assert.equal(heartbeat(report, otherGateway).receipt, undefined);
    assert.deepEqual(heartbeat(report).receipt, { id, sequence: 3 });
    assert.deepEqual(heartbeat(report).receipt, { id, sequence: 3 });
    assert.equal(heartbeat({ ...report, stage: 'failed' }).receipt, undefined);
    assert.deepEqual(heartbeat().assignments, []);
    assert.equal(service.assign(gateway, input).stage, 'confirmed');

    const retry = { ...input, id: 'ac'.repeat(16), fault: 'corrupt_first_chunk' };
    service.assign(gateway, retry);
    await service.sendChunk(gateway, query(retry.id, 0), sink);
    assert.equal(response.bytes[0], image[0] ^ 1);
    assert.deepEqual(response.bytes.subarray(1), image.subarray(1, 16384));
    await service.sendChunk(gateway, encodedQuery(retry.id), sink);
    assert.notEqual(createHash('sha256').update(response.bytes).digest('hex'), negotiated.deflate.sha256);
    const inFlight = service.sendChunk(gateway, query(retry.id, 1), sink);
    service.cancel(gateway, retry.id);
    await assert.rejects(inFlight, { status: 410 });
    assert.equal(heartbeat().assignments[0].cancelled, true);
    await assert.rejects(service.sendChunk(gateway, encodedQuery(retry.id), sink), { status: 410 });
    await assert.rejects(service.sendChunk(otherGateway, query(retry.id, 0), sink), { status: 404 });
    await assert.rejects(service.sendChunk(gateway, query(retry.id, 0), sink), { status: 410 });
    assert.equal(heartbeat({ id: retry.id, sequence: 1, stage: 'cancelled', bytes: 0 }).receipt.id, retry.id);

    const offline = { ...input, id: 'ad'.repeat(16), fault: 'unavailable' };
    service.assign(gateway, offline);
    await assert.rejects(service.sendChunk(gateway, query(offline.id, 0), sink), { status: 503 });
    assert.equal(heartbeat().assignments[0].id, offline.id);
    assert.equal(service.assignments(gateway)[0].stage, 'queued');

    // The Gateway may have activated the image before the portal receives
    // the verification report or the Gateway sees the cancellation.
    assert.equal(heartbeat({ id: offline.id, sequence: 1, stage: 'transferring', bytes: 0 }).receipt.sequence, 1);
    assert.equal(service.cancel(gateway, offline.id).cancelled, 1);
    assert.equal(heartbeat({ id: offline.id, sequence: 2, stage: 'verified', bytes: image.length }).receipt.sequence, 2);
    assert.equal(heartbeat().assignments[0].cancelled, false);
    assert.throws(() => service.cancel(gateway, offline.id), { status: 409 });
    assert.equal(heartbeat({ id: offline.id, sequence: 3, stage: 'installing', bytes: image.length }).receipt.sequence, 3);
    assert.throws(() => service.cancel(gateway, offline.id), { status: 409 });
    assert.equal(heartbeat({ ...report, id: offline.id, sequence: 4 }).receipt.sequence, 4);
    assert.equal(service.cancel(gateway, offline.id).stage, 'confirmed');

    const power = { ...input, id: 'ae'.repeat(16) };
    service.assign(gateway, power);
    const powerFailure = { id: power.id, sequence: 1, stage: 'failed', bytes: 0, reason: 'sensor_power' };
    assert.equal(heartbeat(powerFailure).receipt, undefined);
    assert.equal(heartbeat({ id: power.id, sequence: 1, stage: 'transferring', bytes: 0 }).receipt.sequence, 1);
    assert.equal(heartbeat({ ...powerFailure, sequence: 2 }).receipt.sequence, 2);
    assert.equal(service.assignments(gateway)[0].report.reason, 'sensor_power');

    const ordered = { ...input, id: 'af'.repeat(16) };
    service.observe(gateway, { ...inventory, fuota_profile: 'direct', sensor_status_counter: '0000000000000005' });
    service.assign(gateway, ordered);
    assert.equal(heartbeat({ id: ordered.id, sequence: 1, stage: 'verified', bytes: image.length }).receipt.sequence, 1);
    const confirmed = { id: ordered.id, sequence: 2, stage: 'confirmed', bytes: image.length,
        running_version: '0.3.1', sensor_counter: '000000000000000a' };
    assert.equal(heartbeat(confirmed).receipt.sequence, 2);
    assert.equal(heartbeat(confirmed).receipt.sequence, 2);
    service.observe(gateway, { ...inventory, fuota_profile: 'direct', sensor_status_counter: '0000000000000006' });
    assert.equal(service.observations()[0].version, '0.3.1');
    assert.throws(() => service.assign(gateway, { ...input, id: 'ba'.repeat(16) }), { status: 409 });
    service.observe(gateway, { ...inventory, fuota_profile: 'direct', sensor_status_counter: '000000000000000b' });
    assert.equal(service.observations()[0].version, '0.3.0');

    const fleet = Array.from({ length: 17 }, (_, index) => ({
        ...input, device: `02${index.toString(16).padStart(10, '0')}`,
        id: (index + 1).toString(16).padStart(32, '0')
    }));
    for (const target of fleet) {
        sensors.set(target.device, { ...sensor, device: target.device });
        db.prepare('INSERT INTO registrations VALUES(?,?,?)').run(gateway, target.device, generation);
        service.observe(gateway, { ...inventory, device: target.device, fuota_profile: 'direct' });
    }
    for (const target of fleet.slice(0, 16)) assert.equal(service.assign(gateway, target).stage, 'queued');
    assert.throws(() => service.assign(gateway, fleet[16]), { status: 409, message: 'Firmware queue full' });
    assert.deepEqual(heartbeat().assignments.map(job => job.id), fleet.slice(0, 4).map(job => job.id));
    service.cancel(gateway, fleet[0].id);
    assert.equal(heartbeat({ id: fleet[0].id, sequence: 1, stage: 'cancelled', bytes: 0 }).receipt.id, fleet[0].id);
    assert.equal(service.assign(gateway, fleet[16]).stage, 'queued');
    assert.deepEqual(heartbeat().assignments.map(job => job.id), fleet.slice(1, 5).map(job => job.id));
});
