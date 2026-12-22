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

test('explicit assignments still require an approved Gateway and prevent cross-Gateway pairing', t => {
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

test('LoRa pairing binds an unassigned factory sensor only after its verified proof', t => {
    const f = fixture(t);
    f.service.reserve(device, factory);
    assert.equal(f.service.heartbeat(gateway, pairing(hello)).sensor_sync.pairing.decision, 'reject');
    f.service.complete(device, factory);
    assert.equal(f.service.heartbeat(gateway, pairing(hello)).sensor_sync.pairing.decision, 'reject');
    f.service.putSchema(schema);
    assert.equal(f.service.heartbeat(gateway, pairing(hello)).sensor_sync.pairing.decision, 'reject');
    f.service.assignSite(gateway, { customer: 'Dairy A', site: 'Barn' });
    const ble = pairing(hello);
    ble.pairing.route = 'ble';
    assert.equal(f.service.heartbeat(gateway, ble).sensor_sync.pairing.decision, 'reject');
    assert.throws(() => f.service.heartbeat('ff'.repeat(32), pairing(hello)), /not authorised/i);

    const pending = f.service.heartbeat(gateway, pairing(hello)).sensor_sync;
    assert.equal(pending.operation, undefined);
    const challenge = pending.pairing.message;
    const proof = prove(challenge);
    const bad = proof.message.slice(0, -2) + (proof.message.endsWith('00') ? '01' : '00');
    assert.equal(f.service.heartbeat(gateway, pairing(bad)).sensor_sync.pairing.decision, 'reject');
    assert.equal(f.service.heartbeat(other, pairing(proof.message)).sensor_sync.pairing.decision, 'reject');
    assert.equal(f.service.view().sensors[0].status, 'unassigned');
    assert.equal(f.service.view().sensors[0].generation, 0);
    assert.equal(f.service.view().operations.length, 0);

    f.restart();
    assert.equal(f.service.heartbeat(gateway, pairing(hello)).sensor_sync.pairing.message, challenge);
    const acceptedProof = f.service.heartbeat(gateway, pairing(proof.message)).sensor_sync;
    assert.equal(acceptedProof.operation.type, 'schema');
    assert.equal(acceptedProof.pairing, undefined);
    const sensor = f.service.view().sensors[0];
    assert.equal(sensor.gateway, gateway);
    assert.equal(sensor.asset, null);
    assert.deepEqual(sensor.site, { customer: 'Dairy A', site: 'Barn' });
    assert.equal(sensor.generation, 1);
    assert.equal(sensor.status, 'authorised');
    ack(f.service, acceptedProof.operation);
    f.restart();
    const granted = f.service.heartbeat(gateway, pairing(proof.message)).sensor_sync;
    assert.equal(granted.operation.type, 'pair');
    assert.equal(granted.operation.binding, sensor.binding);
    assert.equal(granted.pairing.message.slice(48), proof.grant.toString('hex'));
    assert.equal(f.service.heartbeat(other, pairing(hello)).sensor_sync.pairing.decision, 'reject');
    f.service.revoke(device);
    assert.equal(f.service.heartbeat(gateway, pairing(hello)).sensor_sync.pairing.decision, 'reject');
});

test('site assets accept several sensors and a cross-site move retires only the old registration', t => {
    const f = fixture(t);
    const a = { customer: 'Dairy A', site: 'Barn' }, b = { customer: 'Dairy B', site: 'Plant' };
    f.service.assignSite(gateway, a); f.service.assignSite(other, b);
    const vat = f.service.createAsset({ ...a, name: 'Milk vat' });
    const tank = f.service.createAsset({ ...b, name: 'Water tank' });
    const second = '020304050608';
    const factorySecond = { ...factory, device: second, serial: 'SECOND-SENSOR', product: 258 };
    const secondSchema = { ...schema, product: 258, fields: [{ ...schema.fields[0], id: 300, unit: 4 }] };
    f.service.reserve(device, factory); f.service.complete(device, factory);
    f.service.reserve(second, factorySecond); f.service.complete(second, factorySecond);
    f.service.putSchema(schema); f.service.putSchema(secondSchema);
    function pairOn(target, sensor, attempt) {
        const packet = Buffer.concat([Buffer.from([0x2e, 1]), Buffer.from(sensor, 'hex'), Buffer.alloc(16, attempt)]);
        const challenge = f.service.heartbeat(target, pairing(packet.toString('hex'))).sensor_sync.pairing.message;
        const proof = prove(challenge).message;
        let sync = f.service.heartbeat(target, pairing(proof)).sensor_sync;
        while (sync.operation.type !== 'pair') {
            sync = f.service.heartbeat(target, { ...pairing(proof),
                result: { id: sync.operation.id, state: 'applied' } }).sensor_sync;
        }
        const operation = sync.operation;
        const profile = f.service.heartbeat(target, { version: 1, result: { id: operation.id, state: 'applied' } }).sensor_sync.operation;
        f.service.heartbeat(target, { version: 1, result: { id: profile.id, state: 'applied' } });
        return operation;
    }
    function read(target, op, counter, value) {
        const { fields: [field] } = op.product === factorySecond.product ? secondSchema : schema;
        return f.service.telemetry(target, { version: 1, data_loss_total: '0', records: [{
            device: op.device, generation: op.generation, binding: op.binding, counter: String(counter),
            product: op.product, schema: 1, observed_utc: 1, rssi_dbm: -60, status: 'decoded',
            fields: [{ id: field.id, kind: field.kind, unit: field.unit, quality: 0, value }]
        }] });
    }
    const original = pairOn(gateway, device, 3);
    const partner = pairOn(gateway, second, 4);
    assert.throws(() => f.service.linkAsset(device, { asset: tank.id }), /this sensor’s site/);
    f.service.linkAsset(device, { asset: vat.id }); f.service.linkAsset(second, { asset: vat.id });
    read(gateway, original, 1, 450); read(gateway, partner, 1, 650);
    let view = f.service.view();
    const properties = view.assets.find(asset => asset.id === vat.id).properties;
    assert.deepEqual(properties.map(value => value.device).sort(), [device, second]);
    assert.deepEqual(properties.map(value => value.fields[0].id).sort((left,right) => left - right), [257,300]);

    const moved = pairOn(other, device, 5);
    assert.equal(moved.generation, 2);
    assert.notEqual(moved.binding, original.binding);
    const deviceNow = f.service.view().sensors.find(sensor => sensor.device === device);
    assert.deepEqual(deviceNow.site, b);
    assert.equal(deviceNow.asset_id, null);
    const removal = f.service.heartbeat(gateway, { version: 1 }).sensor_sync.operation;
    assert.deepEqual([removal.type, removal.device, removal.generation], ['remove', device, 2]);
    assert.equal(f.service.heartbeat(gateway, { version: 1 }).sensor_sync.operation.id, removal.id);
    f.service.linkAsset(device, { asset: tank.id });
    read(other, moved, 1, 750);
    view = f.service.view();
    assert.deepEqual(view.assets.find(asset => asset.id === vat.id).properties.map(value => value.device), [second]);
    assert.deepEqual(view.readings.filter(reading => reading.device === device).map(reading => [reading.asset_id, reading.site]),
        [[tank.id,b],[vat.id,a]]);

    const oldReset = { device, generation: 1, state: 'factory_reset' };
    f.service.heartbeat(gateway, { version: 1, registrations: [oldReset] });
    assert.equal(f.service.view().sensors.find(sensor => sensor.device === device).gateway, other);
    f.service.heartbeat(other, { version: 1, registrations: [{ ...oldReset, generation: 2 }] });
    assert.equal(f.service.view().sensors.find(sensor => sensor.device === device).status, 'unassigned');
    assert.equal(f.service.view().readings.length, 3);
    assert.equal(f.service.heartbeat(other, { version: 1 }).sensor_sync.operation, undefined);

    const returned = pairOn(other, device, 6);
    assert.equal(returned.generation, 3);
    assert.equal(f.service.view().sensors.find(sensor => sensor.device === device).asset_id, null);
    f.service.unlink(device);
    assert.equal(f.service.heartbeat(other, { version: 1 }).sensor_sync.operation.type, 'remove');
    assert.equal(f.service.view().sensors.find(sensor => sensor.device === device).site, null);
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
    const upload = { version: 1, command_results: [] };
    assert.equal((await request('/api/command-results', 'POST', upload, 'Bearer ' + apiKey)).status, 403);
    assert.equal((await request('/api/command-results', 'POST', upload, 'Bearer ' + token)).status, 409);
    dispatcher.sensors.remote.setEnabled(true);
    const handshake = await request('/api/heartbeat', 'POST', managementEnvelope(), 'Bearer ' + token);
    assert.equal((await handshake.json()).management.result_upload, true);
    const { id } = dispatcher.sensors.remote.enqueue(gateway, { type: 'gateway.status' });
    upload.command_results.push(commandResult(id, 'completed', { ppp: true }));
    const result = await request('/api/command-results', 'POST', upload, 'Bearer ' + token);
    assert.equal(result.status, 200);
    assert.deepEqual(await result.json(), { version: 1, receipts: [{ id, state: 'completed' }] });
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

const managementEnvelope = (through = '0000000000000000', extra = {}) => ({
    management: { version: 1, storage_ready: true, accepted_through: through,
        requested_version: 0, applied_version: 0, config_error: 'none', ...extra }
});
const commandResult = (id, state, result = null) => ({
    id, state, result, attempts: 1, phases: state === 'completed' ? 22 : 6, error: 'none'
});

test('management opt-in and durable per-Gateway command ordering respect the advertised watermark', t => {
    const f = fixture(t);
    f.service.setEnabled(true);
    const beat = envelope => f.service.heartbeat(gateway, { version: 1 }, envelope);
    assert.equal(beat(managementEnvelope()).management, undefined);
    f.service.remote.setEnabled(true);
    assert.deepEqual(beat(managementEnvelope()).management, { version: 1, result_upload: true, receipts: [] });
    const high = '2000000000000000';
    beat(managementEnvelope(high));
    const first = f.service.remote.enqueue(gateway, { type: 'gateway.status' });
    const second = f.service.remote.enqueue(gateway, { type: 'gateway.inventory', arguments: { slot: 15 } });
    assert.equal(first.id, '2000000000000001');
    assert.equal(second.id, '2000000000000002');
    assert.throws(() => f.service.remote.enqueue(gateway, { type: 'gateway.inventory', arguments: { slot: 16 } }), /slot/);
    assert.throws(() => f.service.remote.enqueue(gateway, { type: 'gateway.restart', expires_utc: 1 }), /expiry/);
    assert.deepEqual(beat(managementEnvelope(high, { storage_ready: false })).commands, []);
    assert.deepEqual(beat(managementEnvelope(high)).commands.map(command => command.id), [first.id, second.id]);
    const progress = () => f.service.remote.view(gateway).commands.find(command => command.id === first.id);
    const dispatched = commandResult(first.id, 'dispatched');
    const acknowledged = { ...dispatched, state: 'acknowledged', attempts: 2, phases: 14 };
    beat({ ...managementEnvelope(first.id), command_results: [dispatched] });
    assert.equal(progress().state, 'dispatched');
    assert.deepEqual(beat({ ...managementEnvelope(first.id),
        command_results: [acknowledged] }).management.receipts, []);
    f.restart();
    assert.deepEqual(beat({ ...managementEnvelope(high),
        command_results: [dispatched] }).commands.map(command => command.id), [second.id]);
    beat({ ...managementEnvelope(first.id),
        command_results: [{ ...acknowledged, attempts: 1, phases: 6 }] });
    assert.deepEqual(progress().report, acknowledged);
    assert.equal(f.service.remote.enqueue(gateway, { type: 'gateway.diagnostics' }).id, '2000000000000003');
    assert.throws(() => f.service.remote.enqueue(other, { type: 'gateway.status' }), /advertised/);
});

test('commands retain their original deadlines across a portal restart and Gateway outage', t => {
    let utc = 1797408000;
    t.mock.method(Date, 'now', () => utc * 1000);
    const f = fixture(t);
    f.service.setEnabled(true);
    f.service.remote.setEnabled(true);
    const beat = (envelope = managementEnvelope()) => f.service.heartbeat(gateway, { version: 1 }, envelope);
    beat();

    const expires = utc + 60;
    const expired = f.service.remote.enqueue(gateway, { type: 'gateway.restart', expires_utc: expires });
    const next = f.service.remote.enqueue(gateway, { type: 'gateway.status' });
    const originalOffer = beat().commands;
    assert.deepEqual(originalOffer.map(command => command.id), [expired.id, next.id]);

    utc = expires + 1;
    f.restart();
    assert.deepEqual(beat().commands, originalOffer);
    assert.equal(f.service.remote.view(gateway).commands.find(command => command.id === expired.id).state, 'queued');

    // The portal waits for the Gateway to confirm expiry and never rewrites a deadline on retry.
    const report = { id: expired.id, state: 'expired', result: null, attempts: 0, phases: 66, error: 'expired' };
    const upload = { version: 1, command_results: [report] };
    const receipt = { version: 1, receipts: [{ id: expired.id, state: 'expired' }] };
    assert.deepEqual(f.service.remote.results(gateway, upload), receipt);
    assert.deepEqual(beat(managementEnvelope(expired.id)).commands.map(command => command.id), [next.id]);
    f.restart();
    assert.deepEqual(f.service.remote.results(gateway, upload), receipt);
    assert.equal(f.service.remote.view(gateway).commands.find(command => command.id === expired.id).state, 'expired');
});

test('terminal results have exact durable receipts and conflicting or foreign results do not overwrite them', t => {
    const f = fixture(t);
    f.service.setEnabled(true);
    f.service.remote.setEnabled(true);
    f.service.heartbeat(gateway, { version: 1 }, managementEnvelope());
    f.service.heartbeat(other, { version: 1 }, managementEnvelope());
    const { id } = f.service.remote.enqueue(gateway, { type: 'gateway.status' });
    const report = commandResult(id, 'completed', { ppp: true, faults: 0 });
    const envelope = { version: 1, command_results: [report] };
    const exact = { version: 1, receipts: [{ id, state: 'completed' }] };
    assert.deepEqual(f.service.remote.results(other, envelope).receipts, []);
    assert.deepEqual(f.service.remote.results(gateway, envelope), exact);
    f.restart();
    assert.deepEqual(f.service.remote.results(gateway,
        { version: 1, command_results: [{ ...report, result: { faults: 0, ppp: true } }] }), exact);
    assert.deepEqual(f.service.remote.results(gateway,
        { version: 1, command_results: [{ ...report, result: { ppp: false, faults: 0 } }] }).receipts, []);
    assert.deepEqual(f.service.heartbeat(gateway, { version: 1 },
        { ...managementEnvelope(id), command_results: [report] }).management.receipts, exact.receipts);
    assert.throws(() => f.service.remote.results(gateway, { version: 1, command_results: [report, report] }), /Invalid/);
    assert.equal(f.service.remote.view(gateway).commands[0].report.result.ppp, true);
});

test('a rejected result batch rolls back earlier results before the Gateway retries', t => {
    const f = fixture(t);
    f.service.setEnabled(true);
    f.service.remote.setEnabled(true);
    f.service.heartbeat(gateway, { version: 1 }, managementEnvelope());
    const first = f.service.remote.enqueue(gateway, { type: 'gateway.status' }).id;
    const second = f.service.remote.enqueue(gateway, { type: 'gateway.firmware' }).id;
    f.service.heartbeat(gateway, { version: 1 }, managementEnvelope(second));

    const firstReport = commandResult(first, 'completed', { ppp: true });
    const secondReport = commandResult(second, 'completed', { version: '1.2.3' });
    const upload = reports => f.service.remote.results(gateway, { version: 1, command_results: reports });
    assert.throws(() => upload([firstReport, { ...secondReport, result: 'invalid' }]), /result data/);
    f.restart();
    assert.deepEqual(f.service.remote.view(gateway).commands.map(({ id, state, report }) => ({ id, state, report })),
        [second, first].map(id => ({ id, state: 'queued', report: null })));

    const receipt = { version: 1, receipts: [first, second].map(id => ({ id, state: 'completed' })) };
    assert.deepEqual(upload([firstReport, secondReport]), receipt);
    f.restart();
    assert.deepEqual(upload([firstReport, secondReport]), receipt);
});

test('sensor configuration targets an authorised credential generation and retains requested and confirmed versions', t => {
    const f = fixture(t); prepare(f.service);
    f.service.remote.setEnabled(true);
    const initial = f.service.heartbeat(gateway, { version: 1 }, managementEnvelope());
    ack(f.service, initial.sensor_sync.operation);
    const challenge = f.service.heartbeat(gateway, pairing(hello)).sensor_sync.pairing.message;
    const registration = f.service.heartbeat(gateway, pairing(prove(challenge).message)).sensor_sync.operation;
    const target = { device, generation: registration.generation };
    const input = { type: 'sensor.configure', target, arguments: {
        interval_s: 300, threshold: { field: 2, low: 100, high: 500 }, settings: [{ id: 1, value: 4 }]
    } };
    assert.throws(() => f.service.remote.enqueue(gateway,
        { ...input, target: { ...target, generation: registration.generation + 1 } }), /active/);
    const command = f.service.remote.enqueue(gateway, input);
    assert.equal(command.parameters.arguments.version, 1);
    assert.equal(f.service.remote.enqueue(gateway, { ...input, version: 1 }).parameters.arguments.version, 1);
    assert.throws(() => f.service.remote.enqueue(gateway,
        { ...input, version: 1, arguments: { interval_s: 999 } }), /different settings/);
    for (let index = 0; index < 126; index++) {
        f.service.remote.enqueue(gateway, { type: 'gateway.status' });
    }
    assert.throws(() => f.service.remote.enqueue(gateway, { type: 'gateway.status' }), /queue full/);
    const pending = f.service.remote.view(gateway);
    assert.equal(pending.commands.length, 128);
    assert.equal(pending.commands.find(entry => entry.id === command.id).state, 'queued');
    assert.deepEqual(pending.inventory, [{ ...target, requested: 1, applied: 0, interval: null, configuration: null }]);

    const inventory = { ...target, management_requested_version: 1,
        management_applied_version: 1, management_applied_interval_s: 300 };
    f.service.heartbeat(gateway, { version: 1 }, { ...managementEnvelope(command.id), sensor_sync: { inventory } });
    const confirmed = { ...target, requested: 1, applied: 1, interval: 300 };
    const view = () => f.service.remote.view(gateway).inventory[0];
    assert.deepEqual(view(), { ...confirmed, configuration: null });
    const upload = report => f.service.remote.results(gateway, { version: 1, command_results: [report] });
    upload(commandResult(command.id, 'completed', '00000001'));
    assert.ok(!f.service.remote.view(gateway).commands.some(entry => entry.id === command.id));
    assert.deepEqual(view(), { ...confirmed, configuration: input.arguments });
    const read = f.service.remote.enqueue(gateway, { type: 'sensor.configuration', target });
    upload(commandResult(read.id, 'completed', '000000010000012c02fffffffb0000001901fffffffe02ffffffff'));
    assert.deepEqual(view(), { ...confirmed, configuration: {
        interval_s: 300, threshold: { field: 2, low: -5, high: 25 },
        settings: [{ id: 1, value: -2 }, { id: 2, value: -1 }]
    } });
    f.service.heartbeat(gateway, { version: 1 }, { ...managementEnvelope(read.id),
        sensor_sync: { inventory: { ...inventory, management_requested_version: 2, management_applied_version: 2 } } });
    assert.equal(view().configuration, null);
    f.service.revoke(device);
    assert.deepEqual(f.service.remote.view(gateway).inventory, []);
    assert.throws(() => f.service.remote.enqueue(gateway, input), /active/);
});

test('Gateway telemetry is scoped and idempotent with exact receipts across a restart', t => {
    const f = fixture(t);
    f.service.setEnabled(true);
    f.service.remote.setEnabled(true);
    const sample = { id: '1234567890abcdef-00000001', observed_utc: null, clock_source: 0, uptime_s: 120,
        faults: 0, ppp: true, radio: true, signal_dbm: -70, external_power: null, sensors: 1, recent: 1,
        radio_errors: 0, pending: null, lost: null, operational_lost: 0, heap_free: 37000, heap_min: 32000,
        internal_heap_min: 32000, internal_largest: 17000, cell_stack_min: 5700, lora_stack_min: 8800, ui_stack_min: 3500 };
    const input = { version: 1, records: [], data_loss_total: null, gateway: sample };
    const exact = { gateway_receipt: sample.id };
    assert.deepEqual(f.service.telemetry(gateway, input), exact);
    f.restart();
    assert.deepEqual(f.service.telemetry(gateway, input), exact);
    assert.deepEqual(f.service.telemetry(other, { ...input, gateway: { ...sample, ppp: false } }), exact);
    assert.throws(() => f.service.telemetry(gateway, { ...input, gateway: { ...sample, ppp: false } }), /conflict/);
    assert.throws(() => f.service.telemetry(gateway, { ...input, data_loss_total: '0' }), /Invalid/);
    assert.equal(f.service.remote.view(gateway).metrics.length, 1);
    assert.equal(f.service.remote.view(gateway).metrics[0].ppp, true);
});

test('Gateway fault receipts and active-state reconciliation survive a restart', t => {
    const f = fixture(t);
    f.service.setEnabled(true);
    const upload = (sample, source = gateway) => f.service.telemetry(source, sample);
    const diagnostics = (source = gateway) => f.service.remote.view(source).diagnostics;
    const active = { kind: 'fault', id: '1234567890abcdef-00000001', sensor: '0000000000000000',
        code: 6, state: 1, severity: 2, description: 'Portal communication failed', occurrences: 1,
        utc: 0, uptime_s: 5, detail: 503, lost: 0 };
    const reset = { ...active, id: '1234567890abcdef-00000003', code: 16, state: 3, severity: 1,
        description: 'Gateway reset', occurrences: 0, detail: 11, lost: 1 };
    const checkpoint = { kind: 'fault_state', id: reset.id, lost: 1, active: [] };

    const receipt = { gateway_receipt: active.id };
    assert.deepEqual(upload(active), receipt);
    f.restart();
    assert.deepEqual(upload(active), receipt);
    assert.throws(() => upload({ ...active, detail: 502 }), /receipt conflict/);
    assert.deepEqual(diagnostics().active.map(event => event.id), [active.id]);
    assert.equal(diagnostics().recent.length, 1);

    assert.deepEqual(upload(active, other), receipt);
    assert.throws(() => upload(checkpoint), /watermark/);
    upload(reset);
    assert.deepEqual(upload(checkpoint), { gateway_receipt: reset.id });
    f.restart();
    assert.deepEqual(upload(checkpoint), { gateway_receipt: reset.id });
    assert.throws(() => upload({ ...checkpoint, lost: 2 }), /receipt conflict/);
    assert.deepEqual(diagnostics().active, []);
    assert.deepEqual(diagnostics(other).active.map(event => event.id), [active.id]);

    const later = { ...active, id: '1234567890abcdef-00000004', occurrences: 2, lost: 1 };
    upload(later);
    assert.deepEqual(diagnostics().active.map(event => event.id), [later.id]);
    upload({ ...later, id: '1234567890abcdef-00000005', state: 2, detail: 0 });
    assert.deepEqual(diagnostics().active, []);
    assert.equal(diagnostics().recent.length, 4);
});

test('the native Gateway exchanges durable management results and operational telemetry with API Playground',
    { skip: !process.env.SMARTA_PORTAL_WIRE_RUNNER, timeout: 90000 }, async t => {
    const { spawn } = require('node:child_process');
    const { once } = require('node:events');
    const { createInterface } = require('node:readline');
    const f = fixture(t);
    const service = f.service;
    service.setEnabled(true);
    service.remote.setEnabled(true);
    service.putSchema(schema);
    service.heartbeat(gateway, { version: 1 }, managementEnvelope());

    const targets = ['020203040501', '020203040502'].map((identity, index) => {
        const registration = { ...factory, device: identity, serial: 'NATIVE-' + index };
        service.reserve(identity, registration);
        service.complete(identity, registration);
        service.assign(identity, { gateway, asset: registration.serial, schema: 1 });
        let operation = service.heartbeat(gateway, { version: 1 }).sensor_sync.operation;
        while (operation) operation = ack(service, operation).sensor_sync.operation;
        const request = Buffer.concat([Buffer.from([0x2e,1]), Buffer.from(identity,'hex'), Buffer.alloc(16, 2 + index)]);
        const { message } = service.heartbeat(gateway, pairing(request.toString('hex'))).sensor_sync.pairing;
        const result = service.heartbeat(gateway, pairing(prove(message).message)).sensor_sync.operation;
        ack(service, result);
        return { device: identity, generation: result.generation };
    });
    service.remote.enqueue(gateway, { type: 'gateway.status' });
    const radar = process.env.SMARTA_PORTAL_RADAR_WIRE === '1';
    if (radar) {
        service.remote.enqueue(gateway, { type: 'sensor.configure', target: targets[0], arguments: { interval_s: 120 } });
        service.remote.enqueue(gateway, { type: 'sensor.measurement', target: targets[1] });
    } else for (const target of targets) service.remote.enqueue(gateway, { type: 'sensor.information', target });

    const [program, ...args] = JSON.parse(process.env.SMARTA_PORTAL_WIRE_RUNNER);
    const gatewayProcess = spawn(program, [...args, radar ? 'portal-radar-wire' : 'portal-wire'],
        { stdio: ['pipe', 'pipe', 'inherit'] });
    const exited = once(gatewayProcess, 'exit');
    t.after(() => { if (gatewayProcess.exitCode === null) gatewayProcess.kill(); });
    const lines = createInterface({ input: gatewayProcess.stdout });
    const seen = new Set();
    const exchanges = [];
    let finished = false;
    const first = key => { const known = seen.has(key); seen.add(key); return !known; };
    for await (const line of lines) {
        const { route, body, done } = JSON.parse(line);
        if (done) { finished = true; break; }
        exchanges.push(route);
        let reply;
        switch (route) {
        case 'heartbeat':
            reply = service.heartbeat(gateway, { version: 1 }, body);
            if (exchanges.length === 1) {
                // The existing native harness also exercises optional desired state.
                // Explicit configuration authoring is covered by the browser test.
                reply.desired_state = { config_version: 7, configuration: { metrics_interval_s: 60,
                    sound_startup: false, sound_button: true, sound_alerts: true } };
            }
            if (exchanges.length >= 11) {
                reply.management.result_upload = false;
                reply.management.receipts = reply.management.receipts.filter(receipt => !first('result:' + receipt.id));
            } else {
                // Exercise an exact dedicated-upload retry after the Gateway reboots.
                reply.management.receipts = [];
            }
            break;
        case 'command-results':
            reply = service.remote.results(gateway, body);
            reply.receipts = reply.receipts.filter(receipt => !first('result:' + receipt.id));
            break;
        case 'telemetry':
            reply = service.telemetry(gateway, body);
            if (first('telemetry:' + reply.gateway_receipt)) reply = { received: true };
            break;
        default: assert.fail('Unexpected Gateway route ' + route);
        }
        gatewayProcess.stdin.write(JSON.stringify(reply) + '\n');
    }
    assert.deepEqual(await exited, [0, null]);
    assert.equal(finished, true);
    assert.deepEqual(exchanges, ['heartbeat', 'command-results', 'heartbeat', 'command-results', 'command-results',
        'command-results', 'telemetry', 'telemetry', 'telemetry', 'telemetry', 'heartbeat', 'heartbeat', 'heartbeat']);
    f.restart();
    const state = f.service.remote.view(gateway);
    assert.deepEqual(state.commands.map(command => command.state), ['completed', 'completed', 'completed']);
    if (radar) {
        assert.equal(state.commands[1].report.result, '00000001');
        assert.match(state.commands[0].report.result, /^0001053c[0-9a-f]{20}$/);
    } else assert.deepEqual(state.commands.slice(0, 2).map(command => command.report.result), ['2a', '2a']);
    assert.equal(state.gateway.applied, 7);
    assert.deepEqual(state.metrics.map(sample => sample.lost), [null, '4']);
});

test('commissioning heartbeats preserve targeted Gateway OTA offers independently of management negotiation', t => {
    const f = fixture(t);
    f.service.setEnabled(true);
    assert.throws(() => f.service.remote.setFirmware(gateway, '1.2.3-dev'), /stable/);
    assert.throws(() => f.service.remote.setFirmware('f'.repeat(64), '1.2.3'), /authorised/);
    f.service.remote.setFirmware(gateway, '1.2.3');
    f.restart();
    assert.deepEqual(f.service.heartbeat(gateway, { version: 1 }).desired_state, { firmware_version: '1.2.3' });
    assert.equal(f.service.heartbeat(other, { version: 1 }).desired_state, undefined);
    f.service.remote.setEnabled(true);
    const reply = f.service.heartbeat(gateway, { version: 1 }, managementEnvelope());
    assert.equal(reply.management.version, 1);
    assert.equal(reply.desired_state.firmware_version, '1.2.3');
    f.service.remote.setFirmware(gateway, null);
    assert.equal(f.service.heartbeat(gateway, { version: 1 }, managementEnvelope()).desired_state, undefined);
});
