'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createHash, randomBytes } = require('node:crypto');
const { once } = require('node:events');
const http = require('node:http');
const { mkdtemp, rm } = require('node:fs/promises');
const { createServer } = require('node:net');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { after, before, test } = require('node:test');
const { setTimeout: wait } = require('node:timers/promises');
const { crc32 } = require('node:zlib');

const dir = join(__dirname, '..');
const token = () => randomBytes(24).toString('hex');
const credentials = {
    ADMIN_USERNAME: 'automation',
    ADMIN_PASSWORD: token(),
    API_KEY: token(),
    NODE_RED_CREDENTIAL_SECRET: token()
};
const authorization = 'Basic ' + Buffer.from(credentials.ADMIN_USERNAME + ':' + credentials.ADMIN_PASSWORD).toString('base64');
let env, admin, api, dataDir, child, output, file, bytes;

async function freePort() {
    const server = createServer().listen(0, '127.0.0.1');
    await once(server, 'listening');
    const port = server.address().port;
    await new Promise(resolve => server.close(resolve));
    return port;
}

function manage(path, method = 'GET', data, headers = {}) {
    return fetch(admin + '/manage' + path, {
        method, headers: { authorization, 'x-playground-action': '1', 'content-type': 'application/json', ...headers },
        body: Buffer.isBuffer(data) ? data : data === undefined ? undefined : JSON.stringify(data)
    });
}

async function operation(path, method, data, status = 200) {
    const result = await manage(path, method, data);
    const content = await result.json();
    assert.equal(result.status, status, JSON.stringify(content));
    return content;
}

function call(path, options = {}) {
    return fetch(api + path, { ...options, headers: { 'x-api-key': credentials.API_KEY, ...options.headers } });
}

const rule = (path, rules = {}) => ({ name: 'Synthetic ' + path, enabled: true, method: 'GET', path, ...rules });
const make = (path, rules) => operation('/endpoints', 'POST', rule(path, rules));
const text = (body, status = 200) => ({ mode: 'text', body, status });
const data = async result => Buffer.from(await (await result).arrayBuffer());

async function until(poll, timeout = 10000) {
    const expires = Date.now() + timeout;
    while (Date.now() < expires) {
        const value = await poll();
        if (value) return value;
        await wait(25);
    }
    throw new Error('Timed out waiting for ' + poll.name + '\n' + output);
}

async function start() {
    output = '';
    child = spawn(process.execPath, ['src/server.js'], { cwd: dir, env, stdio: ['ignore', 'pipe', 'pipe'] });
    for (const stream of [child.stdout, child.stderr]) stream.on('data', chunk => { output += chunk.toString(); });
    await until(async function ready() {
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

before(async () => {
    dataDir = await mkdtemp(join(tmpdir(), 'api-playground-test-'));
    const adminPort = await freePort();
    const apiPort = await freePort();
    env = {
        ...process.env, ...credentials, DATA_DIR: dataDir, APP_ADMIN_PORT: String(adminPort), APP_API_PORT: String(apiPort),
        MAX_REQUEST_BYTES: '4096', MAX_UPLOAD_BYTES: '33554432', MAX_CHUNK_BYTES: '65536',
        MAX_PENDING_REQUESTS: '2', MAX_CONCURRENT_REQUESTS: '12', MAX_RESPONSE_DELAY_MS: '1000'
    };
    admin = 'http://127.0.0.1:' + adminPort;
    api = 'http://127.0.0.1:' + apiPort;
    await start();
});

after(async () => {
    await stop();
    if (dataDir) await rm(dataDir, { recursive: true, force: true, maxRetries: 5 });
});

test('requires configured credentials and protects dashboard, sockets, editor and management routes', async () => {
    const failed = spawn(process.execPath, ['src/server.js'], { cwd: dir, env: { ...env, ADMIN_PASSWORD: '' } });
    let stderr = '';
    failed.stderr.on('data', bytes => { stderr += bytes; });
    assert.equal((await once(failed, 'exit'))[0], 1);
    assert.match(stderr, /ADMIN_PASSWORD is required/);
    for (const path of ['/dashboard/overview', '/manage/endpoints', '/dashboard/socket.io/?EIO=4&transport=polling']) {
        assert.equal((await fetch(admin + path)).status, 401);
        assert.equal((await fetch(admin + path, { headers: { authorization: 'Basic YTpi' } })).status, 401);
        assert.equal((await fetch(api + path)).status, 404);
    }
    const ws = await new Promise((resolve, reject) => {
        const request = http.get(admin + '/dashboard/socket.io/?EIO=4&transport=websocket', {
            headers: { connection: 'Upgrade', upgrade: 'websocket', 'sec-websocket-version': '13', 'sec-websocket-key': randomBytes(16).toString('base64') }
        }, resolve);
        request.once('error', reject);
        request.on('upgrade', (_, socket) => { socket.destroy(); reject(new Error('Anonymous WebSocket upgraded')); });
    });
    ws.resume();
    assert.equal(ws.statusCode, 401);
    assert.equal((await fetch(admin + '/red/flows', { headers: { authorization } })).status, 404);
    assert.equal((await fetch(admin + '/manage/history', { method: 'DELETE', headers: { authorization } })).status, 403);
    assert.equal((await manage('/history', 'DELETE', undefined, { origin: 'https://example.invalid' })).status, 403);
    assert.equal((await fetch(api + '/api/ping')).status, 401);
    assert.equal((await call('/api/ping', { headers: { 'x-api-key': 'incorrect' } })).status, 401);
    assert.deepEqual(await (await fetch(api + '/api/ping', { headers: { authorization: 'Bearer ' + credentials.API_KEY } })).json(), { ok: true });
    assert.match(await (await fetch(admin + '/dashboard/endpoints', { headers: { authorization } })).text(), /<html/i);
});

test('matches all methods, decoded path parameters, wildcard, headers, queries, JSON, raw bytes and priority', async () => {
    assert.deepEqual(await (await call('/api/heartbeat')).json(), { ok: true });
    assert.deepEqual(await (await call('/api/heartbeat', { method: 'POST' })).json(), { received: true });
    for (const method of ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']) {
        await make('/api/methods', { method, response: { ...text(method, 202), headers: { 'x-method': method } } });
        const reply = await call('/api/methods', { method });
        assert.equal(reply.status, 202);
        assert.equal(reply.headers.get('x-method'), method);
        assert.equal(await reply.text(), method === 'HEAD' ? '' : method);
    }
    await make('/api/matching/*tail', { method: 'POST', response: text('Fallback {{params.tail}}') });
    await make('/api/matching/:device', {
        method: 'POST', priority: 10,
        match: { query: { v: '1' }, headers: { 'x-device': 'mock' }, json: { 'item.enabled': true } },
        response: { mode: 'json', body: '{"name":{{json:params.device}},"count":{{counter}},"private":{{json:headers.x-api-key}}}', headers: { 'x-result': 'test' }, status: 201 }
    });
    const reply = await call('/api/matching/synthetic%20unit?v=1&v=2', {
        method: 'POST', headers: { 'x-device': 'mock', 'content-type': 'application/json' }, body: '{"item":{"enabled":true}}'
    });
    assert.equal(reply.status, 201);
    assert.equal(reply.headers.get('x-result'), 'test');
    assert.deepEqual(await reply.json(), { name: 'synthetic unit', count: 1, private: '[REDACTED]' });
    assert.equal(await (await call('/api/matching/a/b', { method: 'POST' })).text(), 'Fallback a/b');
    await make('/api/raw', { method: 'POST', match: { rawBase64: 'AP8=' }, response: text('matched') });
    assert.equal(await (await call('/api/raw', { method: 'POST', body: Buffer.from([0, 255]) })).text(), 'matched');
    assert.equal((await call('/api/raw', { method: 'POST', body: Buffer.from([0, 254]) })).status, 404);
    assert.equal((await call('/api/unmatched')).status, 404);
    await make('/api/anonymous', { auth: 'none', response: text('anonymous') });
    assert.equal(await (await fetch(api + '/api/anonymous')).text(), 'anonymous');
});

test('applies endpoint lifecycle changes without restarting the runtime', async () => {
    const item = await make('/api/lifecycle', { response: text('first') });
    assert.equal(await (await call(item.path)).text(), 'first');
    await operation('/endpoints/' + item.id, 'PUT', { ...item, method: 'PATCH', path: '/api/lifecycle-v2', response: text('second') });
    assert.equal((await call(item.path)).status, 404);
    assert.equal(await (await call('/api/lifecycle-v2', { method: 'PATCH' })).text(), 'second');
    await operation('/endpoints/' + item.id, 'PATCH', { enabled: false });
    assert.equal((await call('/api/lifecycle-v2', { method: 'PATCH' })).status, 404);
    await operation('/endpoints/' + item.id, 'PATCH', { enabled: true });
    const duplicate = await operation('/endpoints/' + item.id + '/duplicate', 'POST');
    assert.equal(duplicate.enabled, false);
    assert.equal(duplicate.path, '/api/lifecycle-v2');
    assert.equal(await (await call('/api/lifecycle-v2', { method: 'PATCH' })).text(), 'second');
    await operation('/endpoints/' + item.id, 'DELETE');
    assert.equal((await call('/api/lifecycle-v2', { method: 'PATCH' })).status, 404);
    assert.equal((await operation('/endpoints')).some(endpoint => endpoint.id === duplicate.id), true);
});

test('streams a 32 MiB upload and reconstructs a binary exactly from ranges and application-level chunks', async () => {
    const upload = (name, buffer) => manage('/files', 'POST', buffer, { 'content-type': 'application/octet-stream', 'x-file-name': encodeURIComponent(name) });
    assert.equal((await upload('../synthetic.bin', Buffer.alloc(20))).status, 400);
    assert.equal((await upload('oversized.bin', Buffer.alloc(32 * 1024 ** 2 + 1))).status, 413);
    const max = Buffer.alloc(32 * 1024 ** 2, 0x5a);
    const fullSize = await (await upload('limit.bin', max)).json();
    assert.equal(fullSize.size, max.length);
    await operation('/files/' + fullSize.id, 'DELETE');
    bytes = Buffer.from(Array.from({ length: 2057 }, (_, i) => (i * 113 + (i >> 3)) & 255));
    const up = await upload('synthetic.bin', bytes);
    assert.equal(up.status, 200);
    file = await up.json();
    const digest = buffer => createHash('sha256').update(buffer).digest('hex');
    assert.equal(file.sha256, digest(bytes));
    assert.equal(file.crc32, crc32(bytes).toString(16).padStart(8, '0'));
    assert.deepEqual(await data(manage('/files/' + file.id + '/download')), bytes);
    await operation('/files/' + file.id, 'PUT', { displayName: 'Test binary', version: '0.0.1', description: 'Generated fixture' });
    await operation('/examples/distribution', 'POST', { fileId: file.id });
    assert.deepEqual(await data(call('/api/example-binary')), bytes);
    const metadata = await (await call('/api/example-binary/metadata')).json();
    assert.equal(metadata.sha256, digest(bytes));
    assert.equal(metadata.chunkCount, 3);
    for (const [header, start, end] of [['bytes=100-199',100,199],['bytes=-9',2048,2056],['bytes=2048-',2048,2056],['bytes=0-9999',0,2056]]) {
        const response = await call('/api/example-binary', { headers: { range: header } });
        assert.equal(response.status, 206);
        assert.equal(response.headers.get('accept-ranges'), 'bytes');
        assert.equal(response.headers.get('content-length'), String(end - start + 1));
        assert.equal(response.headers.get('content-range'), 'bytes ' + start + '-' + end + '/' + bytes.length);
        assert.deepEqual(await data(Promise.resolve(response)), bytes.subarray(start, end + 1));
    }
    for (const header of ['bytes=9999-', 'bytes=20-10', 'bytes=0-1,4-5', 'items=0-1', 'bytes=-0']) {
        const response = await call('/api/example-binary', { headers: { range: header } });
        assert.equal(response.status, 416);
        assert.equal(response.headers.get('content-range'), 'bytes */2057');
    }
    for (const length of [256, 1024, 4096]) {
        const path = '/api/chunks/' + length;
        await make(path, { response: { mode: 'chunk', fileId: file.id, chunkSize: length, indexParam: 'part' } });
        const chunks = [];
        for (let i = 0; i < Math.ceil(bytes.length / length); i++) {
            const link = path + '?part=' + i;
            const segment = await data(call(link));
            assert.deepEqual(segment, await data(call(link)));
            chunks.push(segment);
        }
        assert.equal(digest(Buffer.concat(chunks)), file.sha256);
    }
    await make('/api/offset/:from', { response: { mode: 'chunk', fileId: file.id, chunkMode: 'offset', offsetParam: 'from', lengthParam: 'take', encoding: 'json' } });
    const offset = await (await call('/api/offset/2048?take=1024')).json();
    assert.deepEqual(Buffer.from(offset.data, 'base64'), bytes.subarray(2048));
    for (const [target, status] of [['/api/offset/3?take=0',400],['/api/offset/3?take=65537',400],['/api/offset/-1?take=1',400],['/api/offset/2057?take=1',416],['/api/offset/9007199254740992?take=1',400]]) {
        assert.equal((await call(target)).status, status);
    }
    await operation('/files/' + file.id, 'DELETE', undefined, 409);
});

test('supports fixed delays, repeated sequence, queues and deterministic response faults', async () => {
    const endpoint = await make('/api/steps', { response: { mode: 'sequence', repeat: 2, delayMs: 60, steps: [text('A'), text('B')] } });
    await operation('/endpoints/' + endpoint.id + '/queue', 'POST', text('next'));
    assert.equal(await (await call(endpoint.path)).text(), 'next');
    const started = performance.now();
    for (const value of ['A', 'A', 'B', 'B', 'A']) assert.equal(await (await call(endpoint.path)).text(), value);
    assert.ok(performance.now() - started >= 260);
    const random = await make('/api/random', { response: { mode: 'random', steps: [text('A'), text('B')] } });
    assert.ok(['A', 'B'].includes(await (await call(random.path)).text()));
    const errors = await make('/api/every-second', { response: text('ok'), fault: { enabled: true, every: 2, action: 'error', status: 503 } });
    for (const status of [200, 503, 200, 503]) assert.equal((await call(errors.path)).status, status);
    const malformed = await make('/api/malformed', { response: { mode: 'json', body: '{"ok":true}' }, fault: { enabled: true, numbers: [1], action: 'malformed' } });
    assert.equal(await (await call(malformed.path)).text(), '{"incomplete":');
    assert.equal(await (await call(malformed.path)).text(), '{"ok":true}');
    for (const action of ['truncate', 'corrupt']) {
        const changed = await make('/api/' + action, {
            response: { mode: 'chunk', fileId: file.id, chunkSize: 256 },
            fault: { enabled: true, action, bytes: 13, numbers: [1] }
        });
        const first = await data(call(changed.path + '?index=0'));
        if (action === 'truncate') assert.deepEqual(first, bytes.subarray(0, 13));
        else {
            assert.equal(first[0], bytes[0] ^ 1);
            assert.deepEqual(first.subarray(1), bytes.subarray(1, 256));
        }
        assert.deepEqual(await data(call(changed.path + '?index=0')), bytes.subarray(0, 256));
    }
    assert.deepEqual(await data(call('/api/example-binary')), bytes);
    for (const action of ['disconnect', 'no-response']) {
        const target = await make('/api/' + action, { fault: { enabled: true, action, timeoutMs: 100 } });
        await assert.rejects(call(target.path));
    }
});

test('delivers manual responses, expires fallback, detects disconnect and bounds pending requests', async () => {
    const item = await make('/api/manual', { response: { mode: 'manual', timeoutMs: 700, fallback: text('expired', 504) } });
    const pending = () => operation('/pending');
    const request = call(item.path);
    const entry = await until(async () => (await pending())[0]);
    assert.deepEqual(await operation('/pending/' + entry.id, 'POST', text('delivered', 202)), { state: 'delivered' });
    assert.equal(await (await request).text(), 'delivered');
    assert.equal((await operation('/history/' + entry.id)).manual, 'delivered');
    const timing = call(item.path);
    const expiring = await until(async () => (await pending())[0]);
    assert.equal(await (await timing).text(), 'expired');
    assert.equal((await operation('/history/' + expiring.id)).manual, 'timed-out');
    await operation('/pending/' + expiring.id, 'POST', text('too late'), 409);
    const controller = new AbortController();
    const first = call(item.path, { signal: controller.signal });
    const second = call(item.path);
    const entries = await until(async () => {
        const rows = await pending();
        return rows.length === 2 && rows;
    });
    assert.equal((await call(item.path)).status, 503);
    controller.abort();
    await assert.rejects(first);
    await until(async () => (await pending()).length === 1);
    await second;
    const states = await Promise.all(entries.map(item => operation('/history/' + item.id)));
    assert.deepEqual(states.map(item => item.manual).sort(), ['disconnected', 'timed-out']);
});

test('bounds advertised payloads, validates import and redacts stored and exported logs', async () => {
    const settings = await operation('/settings');
    await operation('/settings', 'PUT', { ...settings.settings, redacted: ['extra'] });
    const route = await make('/api/log', { method: 'POST', response: { mode: 'json', body: '{"password":"private-response"}', headers: { 'set-cookie': 'session=local-only' } } });
    const result = await call(route.path + '?token=private-query&visible=yes', {
        method: 'POST', headers: { 'content-type': 'application/json', cookie: 'session=private-cookie' },
        body: '{"nested":{"password":"private-payload","extra":"private-extra","text":"<script>synthetic</script>"}}'
    });
    assert.equal(result.status, 200);
    const [row] = await operation('/history?endpointId=' + route.id + '&status=200&method=POST&search=visible');
    const record = await operation('/history/' + row.id);
    assert.equal(record.query.token, '[REDACTED]');
    assert.equal(record.requestHeaders['x-api-key'], '[REDACTED]');
    assert.equal(record.responseHeaders['set-cookie'], '[REDACTED]');
    const exported = JSON.stringify(await operation('/history/export', 'POST', { ids: [row.id] }));
    assert.doesNotMatch(exported, /private-|local-only/);
    assert.match(exported, /<script>synthetic<\/script>/);
    assert.equal((await call(route.path, { method: 'POST', body: Buffer.alloc(4097) })).status, 413);
    const malformed = await call(route.path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"password":"private-incomplete' });
    assert.equal(malformed.status, 200);
    await operation('/config/import', 'POST', { document: { schemaVersion: 2, endpoints: [] } }, 400);
    await operation('/config/import', 'POST', { document: { schemaVersion: 1, endpoints: [], adminPassword: 'synthetic' } }, 400);
    const exportedConfig = await operation('/config');
    assert.equal(exportedConfig.schemaVersion, 1);
    assert.equal(Object.hasOwn(exportedConfig, 'settings'), false);
    const preview = await operation('/config/import', 'POST', { document: exportedConfig });
    assert.ok(preview.actions.every(action => action.action === 'skip' || action.action === 'create'));
    const missing = '00000000-0000-0000-0000-000000000000';
    const document = { schemaVersion: 1, endpoints: [rule('/api/missing', { response: { mode: 'file', fileId: missing } })] };
    assert.deepEqual((await operation('/config/import', 'POST', { document })).missingFiles, [missing]);
    await operation('/config/import', 'POST', { document, preview: false }, 409);
    await operation('/config/import', 'POST', { document, preview: false, allowMissing: true });
    assert.equal((await call('/api/missing')).status, 404);
});

test('preserves configuration, history, bytes and deletions across process replacement', async () => {
    const endpoints = await operation('/endpoints');
    const ping = endpoints.find(item => item.path === '/api/ping');
    await operation('/endpoints/' + ping.id, 'DELETE');
    await stop();
    await start();
    assert.equal((await call('/api/ping')).status, 404);
    assert.equal((await operation('/endpoints')).find(item => item.path === '/api/lifecycle-v2').enabled, false);
    assert.ok((await operation('/history?search=visible')).length);
    assert.deepEqual(await data(call('/api/example-binary')), bytes);
    assert.deepEqual(await operation('/examples', 'POST').then(items => items.map(item => item.path)), ['/api/ping']);
    await operation('/files/' + file.id + '?confirm=true', 'DELETE');
    assert.equal((await call('/api/example-binary')).status, 404);
});

test('rejects excess concurrency while in-flight requests still complete', async () => {
    const endpoint = await make('/api/concurrency', { response: { ...text('ok'), delayMs: 200 } });
    const statuses = await Promise.all(Array.from({ length: 24 }, () => call(endpoint.path).then(async reply => {
        await reply.text();
        return reply.status;
    })));
    assert.ok(statuses.includes(200));
    assert.ok(statuses.includes(429));
    assert.ok(statuses.every(value => [200, 429].includes(value)));
});
