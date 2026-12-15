'use strict';

const assert = require('node:assert/strict');
const { createHmac, hkdfSync } = require('node:crypto');
const { mkdtempSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { test } = require('node:test');
const { createSensorService, authenticator, operationalKeys } = require('../src/sensors');

const gateway = '11'.repeat(32), other = '22'.repeat(32);
const device = '020304050607', key = '01'.repeat(16);
const factory = { device, serial: 'RADAR-TEST-001', product: 257, hardware_revision: 'pilot-1', candidate_key: key };
const schema = { type: 'schema', product: 257, schema: 1, length: 2,
    fields: [{ id: 257, kind: 0, unit: 1, bit: 0, bits: 16, order: 1, signed: 0,
        scale: 1, offset: 0, divisor: 1, min: 150, max: 40000, unavailable: 65535 }] };
const nonce = Buffer.alloc(16, 3);
const hello = Buffer.concat([Buffer.from([0x2e, 1]), Buffer.from(device, 'hex'), nonce]).toString('hex');
const pairing = message => ({ version: 1, pairing: { route: 'lora', window: '44'.repeat(16), message } });

test('commissioning crypto matches the independent Smarta-Protocol C++ known-answer vectors', () => {
    const challenge = Buffer.alloc(92);
    challenge[0] = 0x2e; challenge[1] = 2;
    Buffer.from('02abcdef1234', 'hex').copy(challenge, 2);
    challenge.fill(0x42, 8, 24); challenge.writeUInt32BE(7, 24);
    challenge.fill(0x21, 28, 44); challenge.fill(0x32, 44, 76); challenge.fill(0x52, 76, 92);
    const factory = '000102030405060708090a0b0c0d0e0f';
    // From Smarta-Protocol test/native/test_v2.cpp (0a7ddcb main revision).
    assert.equal(authenticator(factory, challenge, 1).toString('hex'), 'afe3f85a7f6ade8e07cd0145772f6930');
    assert.equal(authenticator(factory, challenge, 2).toString('hex'), '72368c069286642d16bdad1b44846ecc');
    assert.equal(operationalKeys(factory, challenge).toString('hex'),
        'cd3226eab581c4368d1594646a43b4ba6d5a06a0e1ec7de4c62624141d1cc330');
});

function fixture(t) {
    const dataDir = mkdtempSync(join(tmpdir(), 'apg-sensor-test-'));
    const store = { device: id => [gateway, other].includes(id) ? { status: 'approved' } : null };
    let service = createSensorService(store, { dataDir });
    t.after(() => { service.close(); rmSync(dataDir, { recursive: true, force: true }); });
    return { get service() { return service; }, restart() { service.close(); service = createSensorService(store, { dataDir }); } };
}
function prepare(service) {
    service.setEnabled(true);
    service.reserve(device, factory);
    service.complete(device, factory);
    service.putSchema(schema);
    service.assign(device, { gateway, asset: 'test-tank', schema: 1 });
}
function ack(service, operation) {
    return service.heartbeat(gateway, { version: 1, result: { id: operation.id, state: 'applied' } });
}
function prove(challenge) {
    const bytes = Buffer.from(challenge, 'hex');
    // Build the normative transcript independently of the service helper.
    const context = purpose => Buffer.concat([Buffer.from('SMARTA/LORA/V2/'), Buffer.from([purpose]),
        bytes.subarray(2, 8), bytes.subarray(24, 28), bytes.subarray(28, 44), bytes.subarray(44, 76),
        bytes.subarray(8, 24), bytes.subarray(76, 92)]);
    const proof = createHmac('sha256', Buffer.from(key, 'hex')).update(context(1)).digest().subarray(0, 16);
    return { message: Buffer.concat([Buffer.from([0x2e, 3]), bytes.subarray(2, 24), proof]).toString('hex'),
        grant: createHmac('sha256', Buffer.from(key, 'hex')).update(context(2)).digest().subarray(0, 16),
        keys: Buffer.from(hkdfSync('sha256', Buffer.from(key, 'hex'), bytes.subarray(76, 92), context(3), 32)) };
}

test('factory reservations are unique, idempotent and do not rotate retained credentials', t => {
    const { service } = fixture(t);
    const first = service.reserve(device, factory);
    assert.equal(first.factory_key, key);
    assert.equal(service.reserve(device, { ...factory, candidate_key: '02'.repeat(16) }).factory_key, key);
    assert.throws(() => service.reserve(device, { ...factory, serial: 'different' }), /conflict/i);
    assert.throws(() => service.reserve('020304050608', { ...factory, device: '020304050608' }), /conflict/i);
    assert.equal(service.complete(device, factory).state, 'registered');
    assert.equal(service.complete(device, factory).state, 'registered');
    const visible = JSON.stringify(service.view());
    assert.ok(!visible.includes(key));
    assert.ok(!visible.includes('factory_key'));
});

test('schema admission and explicit approved Gateway assignment precede pairing', t => {
    const { service } = fixture(t);
    service.reserve(device, factory); service.complete(device, factory);
    assert.throws(() => service.assign(device, { gateway, asset: 'tank', schema: 1 }), /schema/i);
    service.putSchema(schema);
    assert.throws(() => service.putSchema({ ...schema, length: 3 }), /immutable/i);
    assert.throws(() => service.assign(device, { gateway: 'ff'.repeat(32), asset: 'tank', schema: 1 }), /approved/i);
    service.assign(device, { gateway, asset: 'tank', schema: 1 });
    assert.throws(() => service.assign(device, { gateway: other, asset: 'tank', schema: 1 }), /reassign/i);
    assert.equal(service.heartbeat(other, pairing(hello)).sensor_sync.pairing.decision, 'reject');
});

test('exact challenges, grants and operations survive restart; proof authenticates the complete context', t => {
    const f = fixture(t); prepare(f.service);
    const schemaOperation = f.service.heartbeat(gateway, { version: 1 }).sensor_sync.operation;
    assert.equal(schemaOperation.type, 'schema');
    assert.deepEqual(f.service.heartbeat(gateway, { version: 1 }).sensor_sync.operation, schemaOperation);
    ack(f.service, schemaOperation);
    const challenge = f.service.heartbeat(gateway, pairing(hello)).sensor_sync.pairing.message;
    assert.equal(challenge.length, 184);
    f.restart();
    assert.equal(f.service.heartbeat(gateway, pairing(hello)).sensor_sync.pairing.message, challenge);
    const proof = prove(challenge);
    const bad = proof.message.slice(0, -2) + (proof.message.endsWith('00') ? '01' : '00');
    assert.equal(f.service.heartbeat(gateway, pairing(bad)).sensor_sync.pairing.decision, 'reject');
    const granted = f.service.heartbeat(gateway, pairing(proof.message));
    const op = granted.sensor_sync.operation;
    assert.equal(op.type, 'pair'); assert.equal(op.device, device);
    assert.equal(op.uplink, proof.keys.subarray(0, 16).toString('hex'));
    assert.equal(op.downlink, proof.keys.subarray(16).toString('hex'));
    assert.equal(granted.sensor_sync.pairing.message.slice(48), proof.grant.toString('hex'));
    f.restart();
    assert.deepEqual(f.service.heartbeat(gateway, pairing(proof.message)), granted);
    const profile = ack(f.service, op).sensor_sync.operation;
    assert.equal(profile.type, 'sensor_profile');
    assert.equal(profile.default_interval_s, 3600);
    // A lost grant must remain retrievable while later profile work is queued.
    assert.equal(f.service.heartbeat(gateway, pairing(proof.message)).sensor_sync.pairing.message,
        granted.sensor_sync.pairing.message);
});

test('schema validation rejects overlap, mutable common IDs and malformed fields', t => {
    const { service } = fixture(t);
    service.putSchema(schema);
    assert.throws(() => service.putSchema({ ...schema, product: 258,
        fields: [{ ...schema.fields[0], unit: 2 }] }), /registry/i);
    assert.throws(() => service.putSchema({ ...schema, schema: 2,
        fields: [...schema.fields, { ...schema.fields[0], id: 258 }] }), /overlap/i);
    assert.throws(() => service.putSchema({ ...schema, schema: 2,
        fields: [{ ...schema.fields[0], bits: 17 }] }), /layout/i);
});

test('HTTP admission requires the correct credentials and excludes sensor secrets from history', async t => {
    const { createHash } = require('node:crypto');
    const { createServer } = require('node:http');
    const { loadConfig } = require('../src/config');
    const { openStore } = require('../src/store');
    const { createDispatcher } = require('../src/dispatcher');
    const dataDir = mkdtempSync(join(tmpdir(), 'apg-sensor-http-'));
    const apiKey = 'synthetic-key-for-sensor-tests';
    const config = loadConfig({ DATA_DIR: dataDir, ADMIN_USERNAME: 'test', ADMIN_PASSWORD: 'synthetic-password',
        NODE_RED_CREDENTIAL_SECRET: 'synthetic-credential-secret-for-tests', API_KEY: apiKey, MAX_REQUEST_BYTES: '512' });
    const store = openStore(config);
    const dispatcher = createDispatcher(store, config);
    const server = createServer(dispatcher.dispatch);
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(async () => { await new Promise(resolve => server.close(resolve)); dispatcher.stop(); store.close(); rmSync(dataDir, { recursive: true, force: true }); });
    const origin = 'http://127.0.0.1:' + server.address().port;
    const request = (path, method, input, authorization) => fetch(origin + path, { method,
        headers: { 'content-type': 'application/json', ...(authorization ? { authorization } : {}) }, body: JSON.stringify(input) });
    const path = '/api/factory/sensors/' + device;
    assert.equal((await request(path, 'PUT', factory, 'Bearer ' + apiKey)).status, 409);
    dispatcher.sensors.setEnabled(true);
    assert.equal((await request(path, 'PUT', factory)).status, 403);
    const token = 'A'.repeat(43);
    store.addDevice(gateway, 'Test Gateway', true);
    store.issueToken({ fingerprint: gateway, hash: createHash('sha256').update(token).digest('hex'),
        now: Date.now(), expiresAt: Date.now() + 60000, limit: 4 });
    assert.equal((await request(path, 'PUT', factory, 'Bearer ' + token)).status, 403);
    const reservation = await request(path, 'PUT', factory, 'Bearer ' + apiKey);
    assert.equal(reservation.status, 200);
    assert.equal((await reservation.json()).factory_key, key);
    assert.equal((await request(path, 'PUT', { ...factory, padding: 'x'.repeat(600) }, 'Bearer ' + apiKey)).status, 413);
    assert.equal((await request('/api/heartbeat', 'POST', {}, 'Bearer ' + apiKey)).status, 403);
    const heartbeat = await request('/api/heartbeat', 'POST', {}, 'Bearer ' + token);
    assert.equal(heartbeat.status, 200);
    assert.equal((await heartbeat.json()).received, true);
    assert.equal(store.history({}).length, 0);
    // A configured anonymous rule cannot intercept this reserved namespace.
    const fallback = store.endpoints().find(item => item.path === '/api/heartbeat');
    if (fallback) assert.equal(fallback.hits, 0);
    assert.equal((await request(path, 'PUT', { ...factory, candidate_key: 'bad' }, 'Bearer ' + apiKey)).status, 400);
    assert.equal(store.history({}).length, 0);
});

test('unknown sensors, stale nonces and revoked assignments never obtain a grant', t => {
    const { service } = fixture(t); prepare(service);
    const unknown = hello.replace(device, '020304050608');
    assert.equal(service.heartbeat(gateway, pairing(unknown)).sensor_sync.pairing.decision, 'reject');
    const challenge = service.heartbeat(gateway, pairing(hello)).sensor_sync.pairing.message;
    const proof = prove(challenge);
    const newer = Buffer.from(hello, 'hex'); newer.fill(5, 8, 24);
    const latest = service.heartbeat(gateway, pairing(newer.toString('hex'))).sensor_sync.pairing.message;
    assert.ok(Buffer.from(latest, 'hex').readUInt32BE(24) > Buffer.from(challenge, 'hex').readUInt32BE(24));
    assert.equal(service.heartbeat(gateway, pairing(proof.message)).sensor_sync.pairing.decision, 'reject');
    service.revoke(device);
    assert.equal(service.heartbeat(gateway, pairing(prove(latest).message)).sensor_sync.pairing.decision, 'reject');
});

test('telemetry validates attribution and counters; exact durable receipts are idempotent', t => {
    const f = fixture(t); prepare(f.service);
    ack(f.service, f.service.heartbeat(gateway, { version: 1 }).sensor_sync.operation);
    const challenge = f.service.heartbeat(gateway, pairing(hello)).sensor_sync.pairing.message;
    const registration = f.service.heartbeat(gateway, pairing(prove(challenge).message)).sensor_sync.operation;
    const record = { device, generation: registration.generation, counter: '18446744073709551615',
        binding: registration.binding, product: 257, schema: 1, rssi_dbm: -67, observed_utc: null,
        status: 'decoded', fields: [{ id: 257, kind: 0, unit: 1, quality: 0, value: 2616 }] };
    const upload = { version: 1, data_loss_total: '0', records: [record] };
    const expected = { version: 1, receipts: [{ device, generation: registration.generation, counter: record.counter }] };
    assert.deepEqual(f.service.telemetry(gateway, upload), expected);
    f.restart();
    assert.deepEqual(f.service.telemetry(gateway, upload), expected);
    assert.throws(() => f.service.telemetry(other, upload), /authorised/i);
    assert.throws(() => f.service.telemetry(gateway, { ...upload, records: [{ ...record, binding: 'ff'.repeat(16) }] }), /authorised/i);
    assert.throws(() => f.service.telemetry(gateway, { ...upload, records: [{ ...record, counter: '018446744073709551615' }] }), /counter/i);
    assert.throws(() => f.service.telemetry(gateway, { ...upload, records: [{ ...record, rssi_dbm: -68 }] }), /conflict/i);
    assert.equal(f.service.view().readings.length, 1);
    assert.throws(() => f.service.telemetry(gateway, { ...upload, records: [
        { ...record, counter: '2' }, { ...record, counter: '3', binding: 'ff'.repeat(16) }
    ] }), /authorised/i);
    assert.equal(f.service.view().readings.length, 1); // Whole batch rolled back.
    serviceRevokeAndDrain();
    function serviceRevokeAndDrain() {
        f.service.revoke(device);
        // Historical queued records keep their original authorised attribution.
        assert.deepEqual(f.service.telemetry(gateway, upload), expected);
    }
});
