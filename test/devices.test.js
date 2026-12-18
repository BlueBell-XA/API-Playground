'use strict';

// Device provisioning, challenge-response authentication, token lifecycle and v1.0.1 upgrade acceptance tests.
// Every key pair and identity here is synthetic and generated during the run.
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createHash, generateKeyPairSync, randomBytes, sign } = require('node:crypto');
const { once } = require('node:events');
const { mkdtemp, mkdir, readFile, readdir, rm, writeFile } = require('node:fs/promises');
const { createServer } = require('node:net');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { after, before, test } = require('node:test');
const { setTimeout: wait } = require('node:timers/promises');
const { DatabaseSync } = require('node:sqlite');
const devices = require('../src/devices');
const { authenticator } = require('../src/sensors');

const dir = join(__dirname, '..');
const secret = () => randomBytes(24).toString('hex');
const credentials = { ADMIN_USERNAME: 'automation', ADMIN_PASSWORD: secret(), API_KEY: secret(), NODE_RED_CREDENTIAL_SECRET: secret() };
const authorization = 'Basic ' + Buffer.from(credentials.ADMIN_USERNAME + ':' + credentials.ADMIN_PASSWORD).toString('base64');
const sha256 = value => createHash('sha256').update(value).digest('hex');
const legacyBytes = Buffer.from([1, 2, 3, 250, 251, 252]);
const legacyFile = '11111111-2222-4333-8444-555555555555';
let env, admin, api, dataDir, child, output = '';

async function freePort() {
    const server = createServer().listen(0, '127.0.0.1');
    await once(server, 'listening');
    const { port } = server.address();
    await new Promise(resolve => server.close(resolve));
    return port;
}

async function until(poll, timeout = 10000) {
    const expires = Date.now() + timeout;
    while (Date.now() < expires) {
        const value = await poll();
        if (value) return value;
        await wait(25);
    }
    throw new Error('Timed out\n' + output);
}

async function start() {
    child = spawn(process.execPath, ['src/server.js'], { cwd: dir, env, stdio: ['ignore', 'pipe', 'pipe'] });
    for (const stream of [child.stdout, child.stderr]) stream.on('data', chunk => { output += chunk.toString(); });
    await until(async () => {
        if (child.exitCode !== null) throw new Error(output);
        return fetch(admin + '/health').then(r => r.ok).catch(() => false);
    }, 35000);
}

async function stop() {
    if (!child || child.exitCode !== null || child.signalCode !== null) return;
    const done = once(child, 'exit');
    child.kill();
    await done;
}

function manage(path, method = 'GET', data) {
    return fetch(admin + '/manage' + path, {
        method, headers: { authorization, 'x-playground-action': '1', 'content-type': 'application/json' },
        body: data === undefined ? undefined : JSON.stringify(data)
    });
}

async function operation(path, method, data, status = 200) {
    const result = await manage(path, method, data);
    const content = await result.json();
    assert.equal(result.status, status, path + ' ' + JSON.stringify(content));
    return content;
}

function makeDevice(curve = 'P-256') {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: curve });
    const der = publicKey.export({ format: 'der', type: 'spki' });
    return { privateKey, der, publicKey: der.toString('base64url'), id: sha256(der) };
}

function authPost(path, data, headers = {}) {
    return fetch(api + '/api/auth/' + path, {
        method: 'POST', headers: { 'content-type': 'application/json', ...headers },
        body: typeof data === 'string' ? data : JSON.stringify(data)
    });
}

const challenge = (device, extra = {}) => authPost('challenge', { protocol_version: 1, device_id: device.id, public_key: device.publicKey, ...extra });
const signature = (device, issued, key = device.privateKey, id = device.id) => sign('sha256',
    Buffer.from('API-PLAYGROUND-AUTH-V1\n' + id + '\n' + issued.challenge_id + '\n' + issued.nonce, 'utf8'),
    { key, dsaEncoding: 'der' }).toString('base64url');
const verifyRequest = (device, issued, sig = signature(device, issued)) =>
    authPost('verify', { protocol_version: 1, device_id: device.id, challenge_id: issued.challenge_id, signature: sig });

async function issue(device) {
    const reply = await challenge(device);
    const body = await reply.json();
    assert.equal(reply.status, 200, JSON.stringify(body));
    assert.equal(body.status, 'challenge');
    return body;
}

async function login(device) {
    const reply = await verifyRequest(device, await issue(device));
    const body = await reply.json();
    assert.equal(reply.status, 200, JSON.stringify(body));
    return body;
}

const register = (provisioning, extra = {}, status = 201) => operation('/devices', 'POST', { provisioning, ...extra }, status);
const bearer = token => ({ authorization: 'Bearer ' + token });
const make = (path, auth, extra = {}) => operation('/endpoints', 'POST', {
    name: 'Synthetic ' + path, method: 'GET', path, auth, response: { mode: 'text', body: 'ok' }, ...extra
});

function database(readOnly = false) {
    return new DatabaseSync(join(dataDir, 'playground.sqlite'), { readOnly, timeout: 5000 });
}

// Builds a database exactly as v1.0.1 left it: schema version 1 with rules, a queue, settings, history and a file.
async function legacyFixture() {
    const db = new DatabaseSync(join(dataDir, 'playground.sqlite'));
    db.exec(await readFile(join(dir, 'src', 'migrations', '001.sql'), 'utf8'));
    const rule = (name, method, path, extra = {}) => JSON.stringify({
        name, path, enabled: true, auth: 'inherit', method, description: '', tags: '', priority: 0,
        match: { query: {}, headers: {}, json: {} },
        response: { mode: 'json', body: '{"ok":true}', contentType: '', headers: {}, status: 200, delayMs: 0 },
        fault: { enabled: false, action: 'none', minDelayMs: 0, maxDelayMs: 0, chance: 100, every: 0, numbers: [], status: 503, body: '', contentType: 'text/plain', bytes: 16, timeoutMs: 15000 },
        ...extra
    });
    const insert = db.prepare('INSERT INTO endpoints(data) VALUES (?)');
    insert.run(rule('Heartbeat', 'GET', '/api/heartbeat'));
    insert.run(rule('Receive heartbeat', 'POST', '/api/heartbeat', { response: { mode: 'json', body: '{"received":true}', contentType: '', headers: {}, status: 200, delayMs: 0 } }));
    insert.run(rule('Legacy anonymous', 'GET', '/api/legacy-open', { auth: 'none' }));
    insert.run(rule('Legacy keyed', 'GET', '/api/legacy-keyed', { auth: 'required' }));
    insert.run(rule('Legacy file', 'GET', '/api/legacy-file', { response: { mode: 'file', fileId: legacyFile, chunkSize: 1024, body: '', contentType: '', headers: {}, status: 200, delayMs: 0 } }));
    const queued = insert.run(rule('Legacy queue', 'GET', '/api/legacy-queue')).lastInsertRowid;
    insert.run(rule('Legacy auth namespace', 'POST', '/api/auth/challenge'));
    db.prepare('INSERT INTO queued(endpoint_id,data) VALUES (?,?)').run(queued, JSON.stringify({ mode: 'text', body: 'queued-before-upgrade', contentType: '', headers: {}, status: 200, delayMs: 0 }));
    db.prepare("INSERT INTO settings VALUES ('application', ?)").run(JSON.stringify({ retentionDays: 7, maxEntries: 5000, logBodyBytes: 4096, uploadBytes: 33554432, chunkBytes: 65536, redacted: ['legacy-field'], variables: { stage: 'synthetic' } }));
    const entry = { id: '22222222-3333-4444-8555-666666666666', time: new Date().toISOString(), method: 'GET', path: '/api/legacy-history', state: 'completed', status: 200 };
    db.prepare('INSERT INTO history VALUES (?,?,?,?,?,?,?)').run(entry.id, entry.time, null, entry.method, entry.path, 200, JSON.stringify(entry));
    db.prepare('INSERT INTO files VALUES (?,?,?)').run(legacyFile, JSON.stringify({ filename: 'legacy.bin', displayName: 'Legacy', version: '', description: '', sha256: sha256(legacyBytes), crc32: '00000000', uploadedAt: entry.time }), legacyBytes.length);
    db.close();
    await mkdir(join(dataDir, 'files'), { recursive: true });
    await writeFile(join(dataDir, 'files', legacyFile), legacyBytes);
}

before(async () => {
    dataDir = await mkdtemp(join(tmpdir(), 'api-playground-devices-'));
    await legacyFixture();
    const adminPort = await freePort();
    const apiPort = await freePort();
    env = {
        ...process.env, ...credentials, DATA_DIR: dataDir, APP_ADMIN_PORT: String(adminPort), APP_API_PORT: String(apiPort),
        MAX_DEVICE_TOKENS: '2', MAX_REQUEST_BYTES: '4096', MAX_RESPONSE_DELAY_MS: '1000'
    };
    admin = 'http://127.0.0.1:' + adminPort;
    api = 'http://127.0.0.1:' + apiPort;
    await start();
});

after(async () => {
    await stop();
    if (dataDir) await rm(dataDir, { recursive: true, force: true, maxRetries: 5 });
});

test('upgrades a v1.0.1 database in place without losing rules, queues, settings, history or files', async () => {
    const db = database(true);
    try { assert.equal(db.prepare('PRAGMA user_version').get().user_version, 2); } finally { db.close(); }
    const endpoints = await operation('/endpoints');
    assert.equal(endpoints.length, 7);
    assert.equal(endpoints.find(item => item.path === '/api/auth/challenge').enabled, false);
    const key = { 'x-api-key': credentials.API_KEY };
    assert.deepEqual(await (await fetch(api + '/api/heartbeat', { headers: key })).json(), { ok: true });
    assert.equal((await fetch(api + '/api/heartbeat')).status, 401);
    assert.equal((await fetch(api + '/api/legacy-open')).status, 200);
    assert.equal((await fetch(api + '/api/legacy-keyed')).status, 401);
    assert.equal((await fetch(api + '/api/legacy-keyed', { headers: key })).status, 200);
    assert.deepEqual(Buffer.from(await (await fetch(api + '/api/legacy-file', { headers: key })).arrayBuffer()), legacyBytes);
    assert.equal(await (await fetch(api + '/api/legacy-queue', { headers: key })).text(), 'queued-before-upgrade');
    const settings = (await operation('/settings')).settings;
    assert.deepEqual(settings.redacted, ['legacy-field']);
    assert.deepEqual(settings.variables, { stage: 'synthetic' });
    assert.equal((await operation('/history?search=legacy-history')).length, 1);
    assert.equal((await operation('/files'))[0].id, legacyFile);
    // The application's own export must import again, so the retained reserved rule is left out.
    const exported = await operation('/config');
    assert.equal(exported.endpoints.some(item => item.path.startsWith('/api/auth')), false);
    assert.equal(exported.endpoints.length, 6);
    const preview = await operation('/config/import', 'POST', { document: exported });
    assert.ok(preview.actions.every(action => action.action === 'skip'));
});

test('publishes a test vector that the server implementation verifies', async () => {
    const vector = JSON.parse(await readFile(join(dir, 'docs', 'device-auth-test-vectors.json'), 'utf8'));
    const der = devices.canonicalPublicKey(vector.public_key);
    assert.ok(der);
    assert.equal(der.toString('hex'), vector.public_key_spki_der_hex);
    assert.equal(der.subarray(26).toString('hex'), vector.public_point_uncompressed_hex);
    assert.equal(devices.fingerprint(der), vector.device_id);
    assert.equal(devices.parseProvisioning(vector.provisioning_qr), vector.device_id);
    const message = devices.signedMessage(vector.device_id, vector.challenge_id, vector.nonce);
    assert.equal(message.toString('hex'), vector.signed_message_hex);
    assert.equal(message.toString('utf8'), vector.signed_message_utf8);
    assert.equal(sha256(message), vector.signed_message_sha256_hex);
    assert.equal(Buffer.from(vector.nonce, 'base64url').toString('hex'), vector.nonce_bytes_hex);
    assert.equal(Buffer.from(vector.signature, 'base64url').toString('hex'), vector.signature_der_hex);
    assert.equal(devices.verifySignature(der, vector.device_id, vector.challenge_id, vector.nonce, vector.signature), true);
    const tampered = Buffer.from(vector.signature, 'base64url');
    tampered[tampered.length - 1] ^= 1;
    assert.equal(devices.verifySignature(der, vector.device_id, vector.challenge_id, vector.nonce, tampered.toString('base64url')), false);
    // The documented private scalar must produce the documented public key.
    const { createPrivateKey, createPublicKey } = require('node:crypto');
    const sec1 = Buffer.concat([Buffer.from('30310201010420', 'hex'), Buffer.from(vector.private_scalar_hex, 'hex'), Buffer.from('a00a06082a8648ce3d030107', 'hex')]);
    const derived = createPublicKey(createPrivateKey({ key: sec1, format: 'der', type: 'sec1' })).export({ format: 'der', type: 'spki' });
    assert.equal(derived.toString('base64url'), vector.public_key);
    // A digest-signing embedded API signs SHA-256(message) once. Hashing the digest again must fail verification.
    const doubleHashed = sign('sha256', Buffer.from(vector.signed_message_sha256_hex, 'hex'), { key: createPrivateKey({ key: sec1, format: 'der', type: 'sec1' }), dsaEncoding: 'der' });
    assert.equal(devices.verifySignature(der, vector.device_id, vector.challenge_id, vector.nonce, doubleHashed.toString('base64url')), false);
});

test('keeps unknown devices pending without trusting them or persisting records', async () => {
    const device = makeDevice();
    for (let i = 0; i < 3; i++) {
        const reply = await challenge(device, { serial_number: 'SYN-0001', firmware_version: '0.0.1-test' });
        assert.equal(reply.status, 202);
        assert.equal(reply.headers.get('cache-control'), 'no-store');
        assert.equal(reply.headers.get('retry-after'), '3');
        assert.deepEqual(await reply.json(), { status: 'pending_approval', retry_after_seconds: 3 });
    }
    const db = database(true);
    try { assert.equal(db.prepare('SELECT count(*) AS count FROM devices').get().count, 0); } finally { db.close(); }
    const observed = await operation('/devices/observed');
    assert.equal(observed[0].fingerprint, device.id);
    assert.equal(observed[0].requests, 3);
    assert.deepEqual(await operation('/devices'), []);
    assert.equal((await operation('/history?search=auth')).length, 0);
});

test('validates challenge requests, key algorithms, curves and encodings', async () => {
    const device = makeDevice();
    const base = { protocol_version: 1, device_id: device.id, public_key: device.publicKey };
    const expect = async (data, status, error, headers) => {
        const reply = await authPost('challenge', data, headers);
        assert.equal(reply.status, status, JSON.stringify(data).slice(0, 80));
        assert.equal(reply.headers.get('cache-control'), 'no-store');
        if (error) assert.equal((await reply.json()).error, error);
        else await reply.arrayBuffer();
    };
    await expect('{"protocol_version":1,', 400, 'invalid_request');
    await expect([], 400, 'invalid_request');
    await expect({ ...base, unexpected: true }, 400, 'invalid_request');
    await expect({ ...base, protocol_version: 2 }, 400, 'unsupported_protocol_version');
    await expect({ ...base, protocol_version: '1' }, 400, 'invalid_request');
    await expect({ ...base, device_id: device.id.toUpperCase() }, 400, 'invalid_request');
    await expect({ ...base, imei: 42 }, 400, 'invalid_request');
    await expect({ ...base, model: 'x'.repeat(129) }, 400, 'invalid_request');
    await expect({ ...base, device_id: makeDevice().id }, 400, 'fingerprint_mismatch');
    await expect({ ...base, public_key: device.publicKey + '=' }, 400, 'invalid_public_key');
    await expect({ ...base, public_key: device.der.toString('base64') }, 400, 'invalid_public_key');
    await expect({ ...base, public_key: Buffer.concat([device.der, Buffer.from([0])]).toString('base64url') }, 400, 'invalid_public_key');
    const compressed = Buffer.from(require('node:crypto').createPublicKey({ key: device.der, format: 'der', type: 'spki' })
        .export({ format: 'jwk' }).x, 'base64url');
    const point = device.der.subarray(26);
    const compressedSpki = Buffer.concat([Buffer.from('3039301306072a8648ce3d020106082a8648ce3d030107032200', 'hex'), Buffer.from([2 + (point[64] & 1)]), compressed]);
    await expect({ ...base, public_key: compressedSpki.toString('base64url') }, 400, 'invalid_public_key');
    const offCurve = Buffer.from(device.der);
    offCurve[90] ^= 1;
    await expect({ ...base, public_key: offCurve.toString('base64url'), device_id: sha256(offCurve) }, 400, 'invalid_public_key');
    for (const other of [makeDevice('P-384'), makeDevice('secp256k1')]) {
        await expect({ ...base, public_key: other.publicKey, device_id: other.id }, 400, 'invalid_public_key');
    }
    for (const [type, options] of [['ed25519', {}], ['rsa', { modulusLength: 2048 }]]) {
        const der = generateKeyPairSync(type, options).publicKey.export({ format: 'der', type: 'spki' });
        await expect({ ...base, public_key: der.toString('base64url'), device_id: sha256(der) }, 400, 'invalid_public_key');
    }
    await expect(base, 415, 'unsupported_media_type', { 'content-type': 'text/plain' });
    await expect(JSON.stringify({ ...base, model: 'x'.repeat(3000) }), 413, 'request_too_large');
    assert.equal((await fetch(api + '/api/auth/challenge')).status, 405);
    assert.equal((await authPost('unknown', base)).status, 404);
    assert.equal((await fetch(api + '/api/%61uth/challenge', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(base) })).status, 202);
    assert.equal((await fetch(api + '/api/AUTH/challenge', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(base) })).status, 404);
});

test('registers APG1 provisioning text or fingerprints safely, before or after first contact', async () => {
    const device = makeDevice();
    for (const value of ['APG1:' + device.id.toUpperCase(), 'APG2:' + device.id, 'APG1 ' + device.id, 'APG1:' + device.id.slice(1),
        'APG1:' + device.id + '0', 'apg1:' + device.id, 'APG1:' + device.id.replace(/./, 'g'), '', 42]) {
        await register(value, {}, 400);
    }
    const created = await register('  APG1:' + device.id + '\n', { name: 'Bench unit A' });
    assert.equal(created.id, device.id);
    assert.equal(created.status, 'approved');
    assert.equal(created.state, 'never-authenticated');
    assert.equal(created.publicKeyVerified, false);
    const duplicate = await register(device.id, { name: 'Replacement name', approve: false }, 409);
    assert.match(duplicate.error, /already registered/);
    assert.equal((await operation('/devices/' + device.id)).name, 'Bench unit A');
    assert.equal((await operation('/devices/' + device.id)).status, 'approved');
    const issued = await issue(device);
    assert.match(issued.challenge_id, /^[A-Za-z0-9_-]{22}$/);
    assert.equal(Buffer.from(issued.nonce, 'base64url').length, 32);
    assert.equal(issued.expires_in, 60);
    const detail = await operation('/devices/' + device.id);
    assert.equal(detail.publicKeyVerified, true);

    const later = makeDevice();
    assert.equal((await challenge(later)).status, 202);
    const waiting = await register(later.id, { approve: false });
    assert.equal(waiting.state, 'pending');
    assert.equal(waiting.observed, false);
    assert.equal((await challenge(later)).status, 202);
    await operation('/devices/' + later.id + '/approve', 'POST');
    assert.equal((await challenge(later)).status, 200);
});

test('authenticates by P-256 challenge-response and rejects bad, foreign, expired, replayed and concurrent attempts', async () => {
    const device = makeDevice();
    const other = makeDevice();
    await register('APG1:' + device.id, { name: 'Signer' });
    await register('APG1:' + other.id, { name: 'Other signer' });
    const rejected = async (reply, status = 401) => {
        assert.equal(reply.status, status);
        assert.equal(reply.headers.get('cache-control'), 'no-store');
        const body = await reply.json();
        if (status === 401) assert.deepEqual(body, { status: 'error', error: 'authentication_failed' });
        return body;
    };
    let issued = await issue(device);
    const wrong = Buffer.from(signature(device, issued), 'base64url');
    wrong[wrong.length - 1] ^= 1;
    await rejected(await verifyRequest(device, issued, wrong.toString('base64url')));
    // The failed attempt consumed the challenge.
    await rejected(await verifyRequest(device, issued));
    issued = await issue(device);
    await rejected(await verifyRequest(device, issued, signature(device, issued, makeDevice().privateKey)));
    issued = await issue(device);
    await rejected(await verifyRequest(device, issued, signature(device, issued, device.privateKey, 'f'.repeat(64))));
    issued = await issue(device);
    const foreign = await issue(other);
    await rejected(await verifyRequest(device, foreign, signature(device, foreign)));
    await rejected(await authPost('verify', { protocol_version: 1, device_id: other.id, challenge_id: foreign.challenge_id, signature: signature(device, foreign) }));
    const valid = await verifyRequest(device, issued);
    const token = await valid.json();
    assert.equal(valid.status, 200);
    assert.equal(token.status, 'authenticated');
    assert.equal(token.token_type, 'Bearer');
    assert.equal(token.expires_in, 86400);
    assert.match(token.access_token, /^[A-Za-z0-9_-]{43}$/);
    await rejected(await verifyRequest(device, issued));

    // Use an unambiguous past epoch rather than a 1 ms cross-process boundary.
    const expiring = await issue(device);
    const db = database();
    try { db.prepare('UPDATE device_challenges SET expires_at=? WHERE id=?').run(1, expiring.challenge_id); } finally { db.close(); }
    await rejected(await verifyRequest(device, expiring));

    const contested = await issue(device);
    const sig = signature(device, contested);
    const results = await Promise.all(Array.from({ length: 8 }, () => verifyRequest(device, contested, sig).then(async reply => {
        await reply.arrayBuffer();
        return reply.status;
    })));
    assert.deepEqual(results.filter(status => status === 200).length, 1);
    assert.ok(results.every(status => [200, 401].includes(status)));

    await rejected(await authPost('verify', { protocol_version: 1, device_id: device.id, challenge_id: 'a', signature: sig }), 400);
    await rejected(await authPost('verify', { protocol_version: 1, device_id: device.id, challenge_id: contested.challenge_id, signature: sig, extra: 1 }), 400);
});

test('authorises device tokens per endpoint mode, records identity and keeps static keys working', async () => {
    const device = makeDevice();
    await register('APG1:' + device.id, { name: 'Heartbeat sender' });
    const { access_token: token } = await login(device);
    await make('/api/device-only', 'device', { method: 'POST', response: { mode: 'json', body: '{"device":{{json:device.name}},"id":{{json:device.id}},"auth":{{json:headers.authorization}}}' } });
    await make('/api/either', 'key-or-device');
    await make('/api/key-only', 'required');
    await make('/api/open', 'none');
    const key = { 'x-api-key': credentials.API_KEY };
    const reply = await fetch(api + '/api/device-only', { method: 'POST', headers: { ...bearer(token), 'content-type': 'application/json' }, body: JSON.stringify({ device_id: 'f'.repeat(64), echo: token }) });
    assert.equal(reply.status, 200);
    assert.deepEqual(await reply.json(), { device: 'Heartbeat sender', id: device.id, auth: '[REDACTED]' });
    assert.equal((await fetch(api + '/api/device-only', { method: 'POST', headers: key })).status, 401);
    assert.equal((await fetch(api + '/api/device-only', { method: 'POST', headers: { authorization: 'Bearer ' + credentials.API_KEY } })).status, 401);
    assert.equal((await fetch(api + '/api/device-only', { method: 'POST', headers: bearer(randomBytes(32).toString('base64url')) })).status, 401);
    assert.equal((await fetch(api + '/api/device-only', { method: 'POST' })).status, 401);
    assert.equal((await fetch(api + '/api/either', { headers: key })).status, 200);
    assert.equal((await fetch(api + '/api/either', { headers: bearer(token) })).status, 200);
    assert.equal((await fetch(api + '/api/either')).status, 401);
    assert.equal((await fetch(api + '/api/key-only', { headers: key })).status, 200);
    assert.equal((await fetch(api + '/api/key-only', { headers: bearer(token) })).status, 401);
    assert.equal((await fetch(api + '/api/open')).status, 200);
    // The deployment default is the static API key, so inherited endpoints refuse device tokens.
    assert.equal((await fetch(api + '/api/heartbeat', { headers: bearer(token) })).status, 401);
    assert.equal((await fetch(api + '/api/heartbeat', { headers: key })).status, 200);

    const rows = await operation('/history?deviceId=' + device.id);
    assert.ok(rows.length >= 2);
    assert.ok(rows.every(row => row.deviceId === device.id && row.deviceName === 'Heartbeat sender'));
    const record = await operation('/history/' + rows.find(row => row.status === 200).id);
    assert.deepEqual(record.device, { id: device.id, name: 'Heartbeat sender' });
    assert.equal(record.requestHeaders.authorization, '[REDACTED]');
    const exported = JSON.stringify(await operation('/history/export', 'POST', { ids: rows.map(row => row.id) }));
    assert.equal(exported.includes(token), false);
    assert.match(exported, /\[REDACTED\]/);
    await operation('/history?deviceId=not-a-device', 'GET', undefined, 400);
    const detail = await operation('/devices/' + device.id);
    assert.equal(detail.state, 'active');
    assert.ok(detail.lastSeenAt >= detail.lastAuthAt);
    assert.equal(detail.activeTokens, 1);
});

test('rejects expired and revoked tokens, revokes devices and reauthenticates without new approval', async () => {
    const device = makeDevice();
    await register('APG1:' + device.id, { name: 'Lifecycle unit' });
    await make('/api/lifecycle-device', 'device');
    const call = token => fetch(api + '/api/lifecycle-device', { headers: bearer(token) }).then(reply => reply.status);
    const first = (await login(device)).access_token;
    assert.equal(await call(first), 200);
    const db = database();
    try { db.prepare('UPDATE device_tokens SET expires_at=? WHERE fingerprint=?').run(1, device.id); } finally { db.close(); }
    assert.equal(await call(first), 401);
    let detail = await operation('/devices/' + device.id);
    assert.equal(detail.activeTokens, 0);
    // Token expiry needs only a fresh challenge-response with the same key.
    const second = (await login(device)).access_token;
    assert.equal(await call(second), 200);
    const third = (await login(device)).access_token;
    const fourth = (await login(device)).access_token;
    assert.equal(await call(second), 401, 'MAX_DEVICE_TOKENS=2 evicts the oldest token');
    assert.equal(await call(third), 200);
    detail = await operation('/devices/' + device.id);
    assert.equal(detail.tokens.length, 2);
    assert.equal(JSON.stringify(detail).includes(third), false);
    await operation('/devices/' + device.id + '/tokens/' + detail.tokens[0].id, 'DELETE');
    assert.equal(await call(fourth), 401);
    assert.equal(await call(third), 200);
    assert.deepEqual(await operation('/devices/' + device.id + '/tokens', 'DELETE'), { revoked: 1 });
    assert.equal(await call(third), 401);
    assert.equal((await operation('/devices/' + device.id)).state, 'active');

    const live = (await login(device)).access_token;
    const pendingChallenge = await issue(device);
    const revoked = await operation('/devices/' + device.id + '/revoke', 'POST');
    assert.equal(revoked.state, 'revoked');
    assert.equal(revoked.activeTokens, 0);
    assert.equal(await call(live), 401);
    const refused = await challenge(device);
    assert.equal(refused.status, 403);
    assert.deepEqual(await refused.json(), { status: 'revoked' });
    assert.equal((await verifyRequest(device, pendingChallenge)).status, 401);
    const enabled = await operation('/devices/' + device.id + '/approve', 'POST');
    assert.equal(enabled.status, 'approved');
    assert.equal(await call(live), 401, 'Re-enabling does not resurrect revoked tokens');
    assert.equal(await call((await login(device)).access_token), 200);
    await operation('/devices/' + device.id, 'PATCH', { name: 'Renamed unit' });
    assert.equal((await operation('/devices/' + device.id)).name, 'Renamed unit');
    await operation('/devices/' + device.id, 'PATCH', { name: 'bad\u0007name' }, 400);
    const remaining = (await login(device)).access_token;
    await operation('/devices/' + device.id, 'DELETE');
    assert.equal(await call(remaining), 401);
    assert.equal((await challenge(device)).status, 202);
    await operation('/devices/' + device.id, 'GET', undefined, 404);
});

test('reserves the /api/auth/ namespace against configured endpoints', async () => {
    for (const path of ['/api/auth/challenge', '/api/auth/verify', '/api/auth', '/api/Auth/other', '/api/AUTH/x/y']) {
        const reply = await manage('/endpoints', 'POST', { name: 'Override', method: 'POST', path, auth: 'none', response: { mode: 'text', body: 'override' } });
        assert.equal(reply.status, 400, path);
        assert.match((await reply.json()).error, /reserved/);
    }
    const document = { schemaVersion: 1, endpoints: [{ name: 'Imported override', method: 'POST', path: '/api/auth/verify', response: { mode: 'text' } }] };
    assert.equal((await manage('/config/import', 'POST', { document })).status, 400);
    await make('/api/:section/challenge', 'none', { method: 'POST', priority: 10000, response: { mode: 'text', body: 'override' } });
    await make('/api/*rest', 'none', { method: 'POST', priority: 9999, response: { mode: 'text', body: 'override' } });
    const device = makeDevice();
    const reply = await challenge(device);
    assert.equal(reply.status, 202);
    assert.equal((await reply.json()).status, 'pending_approval');
    const verify = await authPost('verify', { protocol_version: 1, device_id: device.id, challenge_id: 'A'.repeat(22), signature: 'MEUCIQ' });
    assert.equal(verify.status, 401);
    assert.equal((await authPost('other', {})).status, 404);
    assert.equal(await (await fetch(api + '/api/other/challenge', { method: 'POST' })).text(), 'override');
});

test('never stores or logs plaintext issued tokens and keeps registrations across restart', async () => {
    const device = makeDevice();
    await register('APG1:' + device.id, { name: 'Persistent unit' });
    const { access_token: token } = await login(device);
    await make('/api/persistent-device', 'device');
    await stop();
    await start();
    assert.equal((await fetch(api + '/api/persistent-device', { headers: bearer(token) })).status, 200);
    assert.equal((await operation('/devices/' + device.id)).name, 'Persistent unit');
    const challengeReply = await challenge(device);
    assert.equal(challengeReply.status, 200);
    await challengeReply.arrayBuffer();
    for (const name of await readdir(dataDir)) {
        if (!name.startsWith('playground.sqlite')) continue;
        const bytes = await readFile(join(dataDir, name));
        assert.equal(bytes.includes(token), false, name);
        assert.equal(bytes.includes(Buffer.from(token, 'base64url')), false, name);
    }
    const db = database(true);
    try {
        const row = db.prepare('SELECT hash FROM device_tokens WHERE fingerprint=?').get(device.id);
        assert.equal(row.hash, sha256(token));
    } finally { db.close(); }
    assert.equal(output.includes(token), false);
    assert.equal(JSON.stringify(await operation('/config')).includes(device.id), false);
    assert.equal(JSON.stringify(await operation('/pending')).includes(token), false);
});

test('recovers pending Gateway commands and exact receipts after a full HTTP service outage', async () => {
    const device = makeDevice();
    await register(device.id, { name: 'Management outage fixture' });
    const { access_token: token } = await login(device);
    const viewPath = '/remote-management/' + device.id;
    const post = (path, body) => fetch(api + path, {
        method: 'POST', headers: { ...bearer(token), 'content-type': 'application/json' }, body: JSON.stringify(body)
    });
    async function exchange(path, body) {
        const response = await post(path, body);
        const payload = await response.json();
        assert.equal(response.status, 200, path + ' ' + JSON.stringify(payload));
        return payload;
    }
    const heartbeat = (accepted_through = '0000000000000000') => ({
        management: { version: 1, storage_ready: true, accepted_through,
            requested_version: 0, applied_version: 0, config_error: 'none' }
    });
    const upload = (id, result) => ({ version: 1, command_results: [
        { id, state: 'completed', error: 'none', attempts: 1, phases: 22, result }
    ] });
    const receipt = id => ({ version: 1, receipts: [{ id, state: 'completed' }] });
    const queue = type => operation(viewPath + '/commands', 'POST', { type });

    await operation('/sensors/config', 'PUT', { enabled: true });
    await operation('/remote-management/config', 'PUT', { enabled: true });
    try {
        assert.equal((await exchange('/api/heartbeat', heartbeat())).management.result_upload, true);
        const first = await queue('gateway.status');
        const next = await queue('gateway.firmware');
        const sent = (await exchange('/api/heartbeat', heartbeat())).commands;
        assert.deepEqual(sent.map(command => command.id), [first.id, next.id]);
        const firstReport = upload(first.id, { ppp: true, faults: 0 });
        assert.deepEqual(await exchange('/api/command-results', firstReport), receipt(first.id));

        // Stop both HTTP listeners and reuse the same data directory on recovery.
        await stop();
        await assert.rejects(post('/api/command-results', firstReport), error =>
            ['ECONNREFUSED', 'ECONNRESET', 'UND_ERR_SOCKET'].includes(error.cause?.code));
        await start();

        const recovered = await exchange('/api/heartbeat', heartbeat(first.id));
        assert.equal(recovered.management.result_upload, true);
        assert.deepEqual(recovered.commands, [sent[1]]);
        assert.deepEqual(await exchange('/api/command-results', firstReport), receipt(first.id));
        assert.deepEqual(await exchange('/api/command-results', upload(first.id, { ppp: false, faults: 0 })),
            { version: 1, receipts: [] });
        const nextReport = upload(next.id, { running: '0.2.0-dev' });
        assert.deepEqual(await exchange('/api/command-results', nextReport), receipt(next.id));
        const state = await operation(viewPath);
        assert.deepEqual(state.commands.map(({ id, state }) => [id, state]),
            [[next.id, 'completed'], [first.id, 'completed']]);
        const later = await queue('gateway.diagnostics');
        assert.equal(BigInt('0x' + later.id), BigInt('0x' + next.id) + 1n);
    } finally {
        await operation('/remote-management/config', 'PUT', { enabled: false });
        await operation('/sensors/config', 'PUT', { enabled: false });
    }
});

test('serves a radar release over authenticated HTTP and retains update receipts after restart', async () => {
    const owner = makeDevice(), other = makeDevice();
    await register(owner.id, { name: 'Firmware transfer fixture' });
    await register(other.id, { name: 'Unassigned firmware fixture' });
    const { access_token: token } = await login(owner);
    const { access_token: otherToken } = await login(other);
    const device = '02aabbccdd55';
    const factoryKey = randomBytes(16).toString('hex');
    const factoryPath = '/factory/sensors/' + device;
    const factory = { device, serial: 'RADAR-FUOTA-HTTP', product: 257, hardware_revision: 'pilot-1', candidate_key: factoryKey };
    const assignments = '/sensor-firmware/' + owner.id + '/assignments';
    const heartbeat = async envelope => {
        const reply = await fetch(api + '/api/heartbeat', {
            method: 'POST', headers: { ...bearer(token), 'content-type': 'application/json' },
            body: JSON.stringify(envelope)
        });
        const payload = await reply.json();
        assert.equal(reply.status, 200, JSON.stringify(payload));
        return payload;
    };
    const sync = sensor_sync => heartbeat({ sensor_sync: { version: 1, ...sensor_sync } });
    const acknowledge = op => sync({ result: { id: op.id, state: 'applied' } });
    const pair = bytes => sync({ pairing: { route: 'lora', window: randomWindow, message: bytes.toString('hex') } });
    const randomWindow = randomBytes(16).toString('hex');
    const imagePath = process.env.TEST_SENSOR_FIRMWARE_IMAGE;
    // CI can exercise the HTTP contract without an ESP build. A bench run can
    // supply its real 0.3.1 direct-profile app to check full-size delivery.
    const image = imagePath ? await readFile(imagePath) : Buffer.alloc(17000, 0x4c);
    if (!imagePath) {
        image[0] = 0xe9;
        image.writeUInt16LE(9, 12);
        image.writeUInt32LE(0xabcd5432, 32);
        image.fill(0, 48, 112);
        image.write('0.3.1-dev-fuota-direct', 48);
        image.write('smarta_radar_sensor', 80);
    }
    const query = (id, index) => api + '/api/sensor-firmware/chunk?' + new URLSearchParams({ assignment: id, index });
    async function expectStatus(response, status) {
        const reply = await response;
        assert.equal(reply.status, status, await reply.text());
    }

    await operation('/sensors/config', 'PUT', { enabled: true });
    try {
        await operation(factoryPath, 'PUT', factory);
        await operation(factoryPath + '/completion', 'PUT', factory);
        await operation('/sensor-schemas', 'POST', { type: 'schema', product: 257, schema: 1, length: 2,
            fields: [{ id: 257, kind: 0, unit: 1, bit: 0, bits: 16, order: 1, signed: 0,
                scale: 1, offset: 0, divisor: 1, min: 150, max: 40000, unavailable: 65535 }] });
        await operation('/sensors/' + device + '/assignment', 'PUT', { gateway: owner.id, asset: 'firmware-fixture', schema: 1 });
        const schema = (await sync()).sensor_sync.operation;
        assert.equal(schema.type, 'schema');
        await acknowledge(schema);
        const hello = Buffer.concat([Buffer.from([0x2e, 1]), Buffer.from(device, 'hex'), randomBytes(16)]);
        const challenge = Buffer.from((await pair(hello)).sensor_sync.pairing.message, 'hex');
        const proof = Buffer.concat([Buffer.from([0x2e, 3]), challenge.subarray(2, 24),
            authenticator(factoryKey, challenge, 1)]);
        const registration = (await pair(proof)).sensor_sync.operation;
        assert.equal(registration.type, 'pair');
        await acknowledge(registration);

        const upload = await fetch(admin + '/manage/files', {
            method: 'POST', headers: { authorization, 'x-playground-action': '1',
                'content-type': 'application/octet-stream', 'x-file-name': 'radar-0.3.1.bin' },
            body: image
        });
        const file = await upload.json();
        assert.equal(upload.status, 200, JSON.stringify(file));
        assert.equal(file.sha256, sha256(image));
        const release = await operation('/sensor-firmware/releases', 'POST', {
            file: file.id, product: factory.product, hardware_revision: factory.hardware_revision,
            version: '0.3.1', fuota_profile: 'direct'
        });
        const id = randomBytes(16).toString('hex');
        const assignment = { id, device, generation: registration.generation, release: release.id };
        const inventory = { device, generation: assignment.generation, product: factory.product,
            hardware_revision: factory.hardware_revision, running_firmware: '0.3.0',
            sensor_status_counter: '0000000000000005' };
        await sync({ inventory: { ...inventory, fuota_profile: 'expander' } });
        await operation(assignments, 'POST', assignment, 409);
        await sync({ inventory: { ...inventory, fuota_profile: 'direct', sensor_status_counter: '0000000000000006' } });
        assert.equal((await operation(assignments, 'POST', assignment)).stage, 'queued');
        assert.equal((await operation(assignments, 'POST', assignment)).id, id);

        const exchange = report => heartbeat({ sensor_firmware: { version: 1, report } }).then(body => body.sensor_firmware);
        const discovered = (await exchange()).assignments;
        assert.equal(discovered.length, 1);
        const [offer] = discovered;
        assert.deepEqual([offer.id, offer.size, offer.sha256], [id, image.length, sha256(image)]);
        assert.equal(offer.chunkCount, Math.ceil(image.length / offer.chunkSize));
        const chunk = (index, credential = bearer(token)) => fetch(query(id, index), { headers: credential });
        await expectStatus(chunk(0, { 'x-api-key': credentials.API_KEY }), 403);
        await expectStatus(chunk(0, bearer(otherToken)), 404);
        await expectStatus(chunk(offer.chunkCount), 416);

        const pieces = [];
        for (let index = 0; index < offer.chunkCount; index++) {
            const reply = await chunk(index);
            assert.equal(reply.status, 206);
            const start = index * offer.chunkSize;
            const end = Math.min(start + offer.chunkSize, image.length);
            assert.equal(reply.headers.get('content-range'), `bytes ${start}-${end - 1}/${image.length}`);
            assert.equal(reply.headers.get('content-length'), String(end - start));
            assert.equal(reply.headers.get('content-type'), 'application/octet-stream');
            assert.equal(reply.headers.get('cache-control'), 'no-store');
            pieces.push(Buffer.from(await reply.arrayBuffer()));
        }
        assert.deepEqual(Buffer.concat(pieces), image);

        const verified = { id, sequence: 1, stage: 'verified', bytes: image.length };
        const confirmed = { ...verified, sequence: 2, stage: 'confirmed', running_version: '0.3.1',
            sensor_counter: '0000000000000008' };
        assert.deepEqual((await exchange(verified)).receipt, { id, sequence: 1 });
        assert.deepEqual((await exchange(confirmed)).receipt, { id, sequence: 2 });
        await stop();
        await start();
        const recovered = await exchange(confirmed);
        assert.deepEqual(recovered.receipt, { id, sequence: 2 });
        assert.deepEqual(recovered.assignments, []);
        assert.equal((await operation(assignments))[0].stage, 'confirmed');
        await sync({ inventory: { ...inventory, fuota_profile: 'direct', sensor_status_counter: '0000000000000007' } });
        await operation(assignments, 'POST', { ...assignment, id: randomBytes(16).toString('hex') }, 409);
        await expectStatus(chunk(0), 404);
    } finally {
        await operation('/sensors/config', 'PUT', { enabled: false });
    }
});

test('separates authentication traffic from API capacity and bounds per-device polling', async () => {
    await stop();
    env.MAX_AUTH_REQUESTS_PER_MINUTE = '70';
    env.MAX_ANONYMOUS_REQUESTS_PER_MINUTE = '5';
    await start();
    const device = makeDevice();
    const statuses = [];
    for (let i = 0; i < 62; i++) {
        const reply = await challenge(device, { hardware_id: 'synthetic-' + i % 2 });
        statuses.push(reply.status);
        if (reply.status === 429) {
            assert.ok(Number(reply.headers.get('retry-after')) >= 1);
            assert.equal((await reply.json()).status, 'rate_limited');
        } else await reply.arrayBuffer();
    }
    assert.equal(statuses.filter(status => status === 202).length, 60);
    assert.equal(statuses.filter(status => status === 429).length, 2);
    const others = await Promise.all(Array.from({ length: 12 }, () => challenge(makeDevice()).then(async reply => {
        await reply.arrayBuffer();
        return [reply.status, reply.headers.get('retry-after')];
    })));
    assert.ok(others.some(([status]) => status === 429));
    assert.ok(others.filter(([status]) => status === 429).every(([, retry]) => Number(retry) >= 1));
    // Exhausted provisioning and anonymous allowances leave authenticated API capacity untouched.
    for (let i = 0; i < 6; i++) await (await fetch(api + '/api/heartbeat', { headers: { 'x-forwarded-for': '203.0.113.' + i } })).arrayBuffer();
    assert.equal((await fetch(api + '/api/heartbeat')).status, 429);
    for (let i = 0; i < 20; i++) assert.equal((await fetch(api + '/api/heartbeat', { headers: { 'x-api-key': credentials.API_KEY } })).status, 200);
});
