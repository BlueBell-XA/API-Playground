import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtemp, copyFile, rm } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const image = process.argv[2];
if (!image) throw new Error('Pass the image reference to test');
const project = 'playground-test-' + randomBytes(5).toString('hex');
const token = () => randomBytes(24).toString('hex');
const directory = await mkdtemp(join(tmpdir(), 'playground-deployment-'));
const composeFile = join(directory, 'compose.yaml');
await copyFile(new URL('../compose.yaml', import.meta.url), composeFile);
const env = {
    ...process.env,
    PLAYGROUND_IMAGE: image,
    ADMIN_USERNAME: 'acceptance',
    ADMIN_PASSWORD: token(),
    NODE_RED_CREDENTIAL_SECRET: token(),
    API_KEY: token(),
    ADMIN_PORT: process.env.TEST_ADMIN_PORT || '28880',
    API_PORT: process.env.TEST_API_PORT || '28881',
    API_AUTH_ENABLED: 'true',
    MAX_REQUEST_BYTES: '8192'
};
const basic = 'Basic ' + Buffer.from(env.ADMIN_USERNAME + ':' + env.ADMIN_PASSWORD).toString('base64');
const baseAdmin = 'http://127.0.0.1:' + env.ADMIN_PORT;
const baseApi = 'http://127.0.0.1:' + env.API_PORT;
let stage = 'initial startup';
const compose = (...args) => execFileSync('docker', ['compose', '-p', project, '-f', composeFile, ...args], {
    env, cwd: directory, encoding: 'utf8', timeout: 150000
}).trim();
const docker = (...args) => execFileSync('docker', args, { env, cwd: directory, encoding: 'utf8', timeout: 20000 }).trim();
const request = (path, options = {}) => fetch(baseApi + path, {
    ...options, headers: { connection: 'close', 'x-api-key': env.API_KEY, ...options.headers }, signal: AbortSignal.timeout(5000)
});
async function manage(path, method = 'GET', body, headers = {}) {
    const result = await fetch(baseAdmin + '/manage' + path, {
        method, body: Buffer.isBuffer(body) ? body : body && JSON.stringify(body), signal: AbortSignal.timeout(10000),
        headers: { authorization: basic, connection: 'close', 'x-playground-action': '1', 'content-type': 'application/json', ...headers }
    });
    const payload = await result.json();
    assert.equal(result.status, 200, JSON.stringify(payload));
    return payload;
}

try {
    compose('up', '-d', '--wait', '--wait-timeout', '90', '--pull', 'never');
    assert.deepEqual(await (await request('/api/heartbeat')).json(), { ok: true });
    assert.deepEqual(await (await request('/api/heartbeat', { method: 'POST' })).json(), { received: true });
    stage = 'admin listener and ingress authentication';
    assert.equal((await fetch(baseAdmin + '/dashboard/overview', { headers: { connection: 'close' } })).status, 401);
    assert.equal((await fetch(baseAdmin + '/dashboard/socket.io/?EIO=4&transport=polling', { headers: { connection: 'close' } })).status, 401);
    assert.equal((await fetch(baseAdmin + '/dashboard/overview', { headers: { authorization: basic, connection: 'close' } })).status, 200);
    assert.equal((await fetch(baseApi + '/api/ping')).status, 401);
    for (const path of ['/dashboard/overview', '/manage/endpoints', '/red/flows', '/dashboard/socket.io/?EIO=4&transport=polling', '/api/%2e%2e/manage/endpoints', '/api/%2fmanage/endpoints', '/%61pi/heartbeat', '/api//heartbeat', '/api/%5cmanage/endpoints']) {
        const status = await new Promise((resolve, reject) => {
            const req = http.get(baseApi, { path, headers: { authorization: basic, 'x-api-key': env.API_KEY } }, result => {
                result.resume();
                resolve(result.statusCode);
            });
            req.on('error', reject);
        });
        assert.equal(status, 404, path);
    }
    stage = 'network membership and simulated edge client';
    const app = compose('ps', '-q', 'app');
    assert.equal(docker('inspect', '--format', '{{.Config.User}}', app), 'node');
    assert.equal(docker('inspect', '--format', '{{.HostConfig.ReadonlyRootfs}}', app), 'true');
    docker('exec', app, 'node', '-e',
        "const f=require('node:fs'); for(const p of ['/usr/local/bin/npm','node_modules/npm/bin','node_modules/npm/node_modules','package-lock.json']) if(f.existsSync(p)) process.exit(1)");
    const networks = JSON.parse(docker('inspect', '--format', '{{json .NetworkSettings.Networks}}', app));
    assert.deepEqual(Object.keys(networks).sort(), [project + '_control', project + '_origin']);
    assert.equal(docker('network', 'inspect', '--format', '{{.Internal}}', project + '_origin'), 'true');
    docker('run', '--rm', '--network', project + '_edge', '--entrypoint', 'node', '--env', 'API_KEY', image, '-e',
        "const a=require('node:assert/strict'); Promise.all([fetch('http://ingress:8080/api/heartbeat',{headers:{'x-api-key':process.env.API_KEY}}).then(r=>a.equal(r.status,200)),fetch('http://ingress:8080/manage/endpoints').then(r=>a.equal(r.status,404)),a.rejects(fetch('http://app:1880/health',{signal:AbortSignal.timeout(2500)}))]).catch(e=>{console.error(e);process.exit(1)})");
    stage = 'endpoint and file persistence setup';
    const ping = (await manage('/endpoints')).find(item => item.path === '/api/ping');
    await manage('/endpoints/' + ping.id, 'DELETE');
    await manage('/endpoints', 'POST', { name: 'Container example', method: 'GET', path: '/api/persist', response: { mode: 'text', body: 'persisted' } });
    assert.equal(await (await request('/api/persist')).text(), 'persisted');
    const bytes = Buffer.from(Array.from({ length: 1031 }, (_, i) => (i * 17) % 251));
    const file = await manage('/files', 'POST', bytes, { 'content-type': 'application/octet-stream', 'x-file-name': 'acceptance.bin' });
    await manage('/examples/distribution', 'POST', { fileId: file.id });
    const final = await request('/api/example-binary/chunk?index=1');
    assert.deepEqual(Buffer.from(await final.arrayBuffer()), bytes.subarray(1024));
    const partial = await request('/api/example-binary', { headers: { range: 'bytes=1024-' } });
    assert.equal(partial.status, 206);
    assert.equal(partial.headers.get('content-range'), 'bytes 1024-1030/1031');
    stage = 'container replacement';
    compose('up', '-d', '--force-recreate', '--wait', '--wait-timeout', '90', '--pull', 'never');
    assert.notEqual(compose('ps', '-q', 'app'), app);
    assert.equal(await (await request('/api/persist')).text(), 'persisted');
    assert.equal((await request('/api/ping')).status, 404);
    assert.deepEqual(Buffer.from(await (await request('/api/example-binary')).arrayBuffer()), bytes);
    assert.ok((await manage('/history?search=persisted')).length);
    console.log('Container acceptance passed: fresh install, isolated ingress, authentication, binary delivery and volume replacement.');
} catch (error) {
    console.error('Container acceptance failed during ' + stage);
    console.error(compose('logs', '--no-color', '--tail', '40'));
    throw error;
} finally {
    compose('down', '-v');
    await rm(directory, { recursive: true, force: true });
}
