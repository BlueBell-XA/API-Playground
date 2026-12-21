import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createHmac, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { mkdtemp, copyFile, readFile, rm } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inflateSync } from 'node:zlib';

const image = process.argv[2];
const previousImage = process.argv[3];
if (!image) throw new Error('Pass the image reference to test');
const project = 'playground-test-' + randomBytes(5).toString('hex');
const token = () => randomBytes(24).toString('hex');
const directory = await mkdtemp(join(tmpdir(), 'playground-deployment-'));
const composeFile = join(directory, 'compose.tunnel.yaml');
const profileFile = join(directory, 'compose.yaml');
await Promise.all([
    copyFile(new URL('../compose.tunnel.yaml', import.meta.url), composeFile),
    copyFile(new URL('../compose.yaml', import.meta.url), profileFile)
]);
const env = {
    ...process.env,
    PLAYGROUND_IMAGE: image,
    ADMIN_USERNAME: 'acceptance',
    ADMIN_PASSWORD: token(),
    NODE_RED_CREDENTIAL_SECRET: token(),
    API_KEY: token(),
    CLOUDFLARE_TUNNEL_TOKEN: token(),
    ADMIN_BIND: '127.0.0.1',
    ADMIN_PORT: process.env.TEST_ADMIN_PORT || '28880',
    API_BIND: '127.0.0.1',
    API_PORT: process.env.TEST_API_PORT || '28881',
    API_AUTH_ENABLED: 'true',
    MAX_REQUEST_BYTES: '8192'
};
const basic = 'Basic ' + Buffer.from(env.ADMIN_USERNAME + ':' + env.ADMIN_PASSWORD).toString('base64');
const baseAdmin = 'http://127.0.0.1:' + env.ADMIN_PORT;
const baseApi = 'http://127.0.0.1:' + env.API_PORT;
const upgradeBytes = Buffer.from([4, 0, 255, 8, 32, 109]);
let stage = 'initial startup';
const composeCommand = (file, vars, ...args) => execFileSync('docker', ['compose', '-p', project, '-f', file, ...args], {
    env: vars, cwd: directory, encoding: 'utf8', timeout: 150000
}).trim();
const compose = (...args) => composeCommand(composeFile, env, ...args);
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

// A synthetic device identity generated for this run, using the documented protocol through the public ingress.
const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const deviceKey = publicKey.export({ format: 'der', type: 'spki' });
const deviceId = createHash('sha256').update(deviceKey).digest('hex');
const auth = (path, data) => fetch(baseApi + '/api/auth/' + path, {
    method: 'POST', body: JSON.stringify(data), signal: AbortSignal.timeout(5000),
    headers: { connection: 'close', 'content-type': 'application/json' }
});
async function deviceLogin() {
    const challenge = await auth('challenge', { protocol_version: 1, device_id: deviceId, public_key: deviceKey.toString('base64url') });
    const issued = await challenge.json();
    assert.equal(challenge.status, 200, JSON.stringify(issued));
    const message = Buffer.from(['API-PLAYGROUND-AUTH-V1', deviceId, issued.challenge_id, issued.nonce].join('\n'), 'utf8');
    const signature = sign('sha256', message, { key: privateKey, dsaEncoding: 'der' }).toString('base64url');
    const verified = await auth('verify', { protocol_version: 1, device_id: deviceId, challenge_id: issued.challenge_id, signature });
    const result = await verified.json();
    assert.equal(verified.status, 200, JSON.stringify(result));
    return result.access_token;
}

async function prepareFirmwareTransfer(imagePath, factory, deviceToken) {
    const device = factory.device;
    const gatewayPost = async (path, envelope) => {
        const response = await request(path, { method: 'POST', body: JSON.stringify(envelope),
            headers: { 'x-api-key': '', authorization: 'Bearer ' + deviceToken, 'content-type': 'application/json' } });
        const payload = await response.json();
        assert.equal(response.status, 200, path + ' ' + JSON.stringify(payload));
        return payload;
    };
    const heartbeat = envelope => gatewayPost('/api/heartbeat', envelope);
    const sync = sensor_sync => heartbeat({ sensor_sync: { version: 1, ...sensor_sync } });
    const window = randomBytes(16).toString('hex');
    const pair = message => sync({ pairing: { route: 'lora', window, message: message.toString('hex') } });
    const ack = operation => sync({ result: { id: operation.id, state: 'applied' } });
    await manage('/sensor-schemas', 'POST', { type: 'schema', product: factory.product, schema: 1, length: 2,
        fields: [{ id: 257, kind: 0, unit: 1, bit: 0, bits: 16, order: 1, signed: 0,
            scale: 1, offset: 0, divisor: 1, min: 150, max: 40000, unavailable: 65535 }] });
    await manage('/sensors/' + device + '/assignment', 'PUT', { gateway: deviceId, asset: 'container-fixture', schema: 1 });
    const schema = (await sync()).sensor_sync.operation;
    assert.equal(schema.type, 'schema');
    await ack(schema);
    const hello = Buffer.concat([Buffer.from([0x2e, 1]), Buffer.from(device, 'hex'), randomBytes(16)]);
    const challenge = Buffer.from((await pair(hello)).sensor_sync.pairing.message, 'hex');
    const context = Buffer.concat([Buffer.from('SMARTA/LORA/V2/'), Buffer.from([1]), challenge.subarray(2, 8),
        challenge.subarray(24, 28), challenge.subarray(28, 44), challenge.subarray(44, 76),
        challenge.subarray(8, 24), challenge.subarray(76, 92)]);
    const mac = createHmac('sha256', Buffer.from(factory.candidate_key, 'hex')).update(context).digest().subarray(0, 16);
    const proof = Buffer.concat([Buffer.from([0x2e, 3]), challenge.subarray(2, 24), mac]);
    const registration = (await pair(proof)).sensor_sync.operation;
    assert.equal(registration.type, 'pair');
    await ack(registration);
    await sync({ inventory: { device, generation: registration.generation, product: factory.product,
        hardware_revision: factory.hardware_revision, running_firmware: '0.3.0', fuota_profile: 'direct',
        sensor_status_counter: '0000000000000005' } });

    const image = await readFile(imagePath);
    const file = await manage('/files', 'POST', image, { 'content-type': 'application/octet-stream', 'x-file-name': 'radar-0.3.1.bin' });
    const digest = createHash('sha256').update(image).digest('hex');
    assert.equal(file.sha256, digest);
    const release = await manage('/sensor-firmware/releases', 'POST', { file: file.id, product: factory.product,
        hardware_revision: factory.hardware_revision, version: '0.3.1', fuota_profile: 'direct' });
    const assignmentPath = '/sensor-firmware/' + deviceId + '/assignments';
    const exchange = (report, accept_compression) =>
        heartbeat({ sensor_firmware: { version: 1, report, accept_compression } }).then(body => body.sensor_firmware);
    const chunkPath = (id, index, encoding) => '/api/sensor-firmware/chunk?' +
        new URLSearchParams({ assignment: id, index, ...(encoding ? { encoding } : {}) });
    const fetchChunk = (id, index, encoding) => request(chunkPath(id, index, encoding), {
        headers: { 'x-api-key': '', authorization: 'Bearer ' + deviceToken }
    });
    const assign = async (fault = '') => {
        const id = randomBytes(16).toString('hex');
        assert.equal((await manage(assignmentPath, 'POST', {
            id, device, generation: registration.generation, release: release.id, fault
        })).stage, 'queued');
        return id;
    };
    const cancel = async id => {
        assert.equal((await manage(assignmentPath + '/' + id + '/cancel', 'POST')).cancelled, 1);
        const response = await fetchChunk(id, 0);
        assert.equal(response.status, 410);
        await response.arrayBuffer();
        const receipt = await exchange({ id, sequence: 1, stage: 'cancelled', bytes: 0 });
        assert.deepEqual(receipt.receipt, { id, sequence: 1 });
        assert.deepEqual(receipt.assignments, []);
    };

    const outage = await assign('unavailable');
    const unavailable = await fetchChunk(outage, 0);
    assert.equal(unavailable.status, 503);
    await unavailable.arrayBuffer();
    assert.equal((await exchange()).assignments[0].id, outage);
    await cancel(outage);

    const corrupted = await assign('corrupt_first_chunk');
    const [corruptOffer] = (await exchange()).assignments;
    assert.deepEqual([corruptOffer.id, corruptOffer.sha256], [corrupted, digest]);
    const corruptResponse = await fetchChunk(corrupted, 0);
    assert.equal(corruptResponse.status, 206);
    const flipped = Buffer.from(image.subarray(0, corruptOffer.chunkSize));
    flipped[0] ^= 1;
    assert.deepEqual(Buffer.from(await corruptResponse.arrayBuffer()), flipped);
    const [compressedCorruptOffer] = (await exchange(undefined, 'deflate')).assignments;
    const corruptEncoded = await fetchChunk(corrupted, 0, 'deflate');
    assert.equal(corruptEncoded.status, 206);
    const corruptHeader = Buffer.from(await corruptEncoded.arrayBuffer());
    assert.throws(() => inflateSync(corruptHeader, { maxOutputLength: image.length }));
    await cancel(corrupted);

    // Retry the stored release with a new assignment ID and no injected fault.
    const id = await assign();
    const firstOffer = (await exchange()).assignments;
    assert.equal(firstOffer.length, 1);
    const [offer] = firstOffer;
    assert.deepEqual([offer.id, offer.sha256, offer.size], [id, digest, image.length]);
    assert.equal(offer.chunkCount, Math.ceil(image.length / offer.chunkSize));
    assert.equal(offer.deflate, undefined);
    const encodedOffers = (await exchange(undefined, 'deflate')).assignments;
    const compressed = encodedOffers[0].deflate;
    assert(compressed.size < image.length && compressed.sha256 === compressedCorruptOffer.deflate.sha256);
    assert.equal((await request(chunkPath(id, 0))).status, 403);
    const chunk = async index => {
        const response = await fetchChunk(id, index, 'deflate');
        assert.equal(response.status, 206);
        const start = index * compressed.chunkSize;
        const end = Math.min(start + compressed.chunkSize, compressed.size);
        assert.equal(response.headers.get('content-range'), `bytes ${start}-${end - 1}/${compressed.size}`);
        assert.equal(response.headers.get('content-length'), String(end - start));
        assert.equal(response.headers.get('cache-control'), 'no-store');
        return Buffer.from(await response.arrayBuffer());
    };
    const pieces = [await chunk(0)];
    // The caller replaces both containers while retaining the disposable data volume.
    return async () => {
        assert.deepEqual((await exchange()).assignments, firstOffer);
        assert.deepEqual((await exchange(undefined, 'deflate')).assignments, encodedOffers);
        const managementPath = '/remote-management/' + deviceId;
        await manage('/remote-management/config', 'PUT', { enabled: true });
        const managementSession = { version: 1, storage_ready: true, accepted_through: '0000000000000000',
            requested_version: 0, applied_version: 0, config_error: 'none' };
        assert.equal((await heartbeat({ management: managementSession })).management.result_upload, true);
        const command = await manage(managementPath + '/commands', 'POST', { type: 'gateway.status' });
        const duringDownload = await heartbeat({
            management: managementSession,
            sensor_firmware: { version: 1, accept_compression: 'deflate',
                report: { id, sequence: 1, stage: 'downloading', bytes: pieces[0].length } }
        });
        assert.equal(duringDownload.management.result_upload, true);
        assert.deepEqual(duringDownload.commands.map(item => item.id), [command.id]);
        assert.deepEqual(duringDownload.sensor_firmware.receipt, { id, sequence: 1 });
        assert.deepEqual(duringDownload.sensor_firmware.assignments, encodedOffers);
        const reading = { device, generation: registration.generation, counter: '6', binding: registration.binding,
            product: factory.product, schema: 1, rssi_dbm: -67, observed_utc: null, status: 'decoded',
            fields: [{ id: 257, kind: 0, unit: 1, quality: 0, value: 2616 }] };
        const commandResult = { id: command.id, state: 'completed', error: 'none', attempts: 1, phases: 22,
            result: { ppp: true, faults: 0 } };
        // Exercise the same authenticated Gateway on all three ingress routes
        // while the assignment remains in its download phase.
        const [nextBytes, telemetry, management] = await Promise.all([
            chunk(compressed.chunkCount > 1 ? 1 : 0),
            gatewayPost('/api/telemetry', { version: 1, data_loss_total: '0', records: [reading] }),
            gatewayPost('/api/command-results', { version: 1, command_results: [commandResult] })
        ]);
        assert.deepEqual(telemetry, { version: 1, receipts: [{ device, generation: registration.generation, counter: '6' }] });
        assert.deepEqual(management, { version: 1, receipts: [{ id: command.id, state: 'completed' }] });
        assert.equal((await manage(managementPath)).commands[0].state, 'completed');
        if (compressed.chunkCount > 1) pieces.push(nextBytes);
        for (let index = 2; index < compressed.chunkCount; index++) pieces.push(await chunk(index));
        const encoded = Buffer.concat(pieces);
        assert.equal(createHash('sha256').update(encoded).digest('hex'), compressed.sha256);
        assert.deepEqual(inflateSync(encoded, { maxOutputLength: image.length }), image);
        const verified = { id, sequence: 2, stage: 'verified', bytes: image.length };
        const confirmed = { ...verified, sequence: 3, stage: 'confirmed', running_version: '0.3.1',
            sensor_counter: '0000000000000007' };
        assert.deepEqual((await exchange(verified)).receipt, { id, sequence: 2 });
        for (let replay = 0; replay < 2; replay++) {
            const reply = await exchange(confirmed);
            assert.deepEqual(reply.receipt, { id, sequence: 3 });
            assert.deepEqual(reply.assignments, []);
        }
        assert.equal((await manage(assignmentPath))[0].stage, 'confirmed');
        console.log(`Sensor firmware acceptance passed: outage, corruption, cancellation, concurrent telemetry and management, and ${compressed.chunkCount} DEFLATE chunks across container replacement (${compressed.size}/${image.length} bytes).`);
    };
}

async function health(container, expected) {
    const end = Date.now() + 35000;
    while (Date.now() < end) {
        if (docker('inspect', '--format', '{{.State.Health.Status}}', container) === expected) return;
        await new Promise(resolve => setTimeout(resolve, 250));
    }
    throw new Error('Timed out waiting for ingress to become ' + expected);
}

try {
    stage = 'standalone Compose validation';
    const model = JSON.parse(compose('config', '--format', 'json'));
    const profile = JSON.parse(composeCommand(profileFile, env, '--profile', 'tunnel', 'config', '--format', 'json'));
    assert.deepEqual(profile.services.cloudflared.profiles, ['tunnel']);
    delete profile.services.cloudflared.profiles;
    assert.deepEqual(model, profile);
    assert.deepEqual(compose('config', '--services').split(/\r?\n/).sort(), ['app', 'cloudflared', 'ingress']);
    assert.throws(() => composeCommand(composeFile, { ...env, CLOUDFLARE_TUNNEL_TOKEN: '' }, 'config', '--quiet'), /Set CLOUDFLARE_TUNNEL_TOKEN/);
    if (previousImage) {
        stage = 'upgrade fixture on previous release';
        composeCommand(composeFile, { ...env, PLAYGROUND_IMAGE: previousImage },
            'up', '-d', '--wait', '--wait-timeout', '90', '--pull', 'never', 'app');
        const file = await manage('/files', 'POST', upgradeBytes, {
            'content-type': 'application/octet-stream', 'x-file-name': 'prior-version.bin'
        });
        await manage('/endpoints', 'POST', {
            name: 'Upgrade fixture', method: 'GET', path: '/api/previous-release', response: { mode: 'file', fileId: file.id }
        });
        await manage('/endpoints', 'POST', {
            name: 'Previous auth namespace rule', method: 'POST', path: '/api/auth/challenge', auth: 'none', response: { mode: 'text', body: 'legacy' }
        });
        assert.equal((await manage('/test', 'POST', { path: '/api/previous-release', method: 'GET' })).status, 200);
    }
    // Start the services that can be exercised without a provisioned Cloudflare tunnel.
    stage = 'initial startup';
    compose('up', '-d', '--wait', '--wait-timeout', '90', '--pull', 'never', 'app', 'ingress');
    if (previousImage) {
        stage = 'upgrade data compatibility';
        assert.ok((await manage('/history?search=previous-release')).length);
        assert.deepEqual(Buffer.from(await (await request('/api/previous-release')).arrayBuffer()), upgradeBytes);
        assert.equal((await manage('/endpoints')).find(item => item.path === '/api/auth/challenge').enabled, false);
    }
    stage = 'device provisioning through ingress';
    const pending = await auth('challenge', { protocol_version: 1, device_id: deviceId, public_key: deviceKey.toString('base64url') });
    assert.equal(pending.status, 202);
    assert.equal(pending.headers.get('cache-control'), 'no-store');
    assert.deepEqual(await pending.json(), { status: 'pending_approval', retry_after_seconds: 3 });
    const registration = await fetch(baseAdmin + '/manage/devices', {
        method: 'POST', body: JSON.stringify({ provisioning: 'APG1:' + deviceId, name: 'Container device' }), signal: AbortSignal.timeout(10000),
        headers: { authorization: basic, connection: 'close', 'x-playground-action': '1', 'content-type': 'application/json' }
    });
    assert.equal(registration.status, 201);
    await manage('/endpoints', 'POST', { name: 'Device heartbeat', method: 'POST', path: '/api/device-heartbeat', auth: 'device', response: { mode: 'json', body: '{"device":{{json:device.name}}}' } });
    const deviceToken = await deviceLogin();
    const deviceCall = token => fetch(baseApi + '/api/device-heartbeat', { method: 'POST', signal: AbortSignal.timeout(5000), headers: { connection: 'close', authorization: 'Bearer ' + token } });
    assert.deepEqual(await (await deviceCall(deviceToken)).json(), { device: 'Container device' });
    assert.equal((await request('/api/device-heartbeat', { method: 'POST' })).status, 401);
    assert.equal((await manage('/history?deviceId=' + deviceId)).length, 1);
    assert.deepEqual(await (await request('/api/heartbeat')).json(), { ok: true });
    assert.deepEqual(await (await request('/api/heartbeat', { method: 'POST' })).json(), { received: true });
    stage = 'admin listener and ingress authentication';
    assert.equal((await fetch(baseAdmin + '/dashboard/overview', { headers: { connection: 'close' } })).status, 401);
    assert.equal((await fetch(baseAdmin + '/dashboard/socket.io/?EIO=4&transport=polling', { headers: { connection: 'close' } })).status, 401);
    assert.equal((await fetch(baseAdmin + '/dashboard/overview', { headers: { authorization: basic, connection: 'close' } })).status, 200);
    assert.equal((await fetch(baseApi + '/api/ping')).status, 401);
    for (const path of ['/health', '/_playground/ready', '/dashboard/overview', '/manage/endpoints', '/manage/devices', '/red/flows', '/dashboard/socket.io/?EIO=4&transport=polling', '/api/%2e%2e/manage/endpoints', '/api/%2fmanage/endpoints', '/%61pi/heartbeat', '/api//heartbeat', '/api/%5cmanage/endpoints']) {
        const status = await new Promise((resolve, reject) => {
            const req = http.get(baseApi, { path, headers: { authorization: basic, 'x-api-key': env.API_KEY } }, result => {
                result.resume();
                resolve(result.statusCode);
            });
            req.on('error', reject);
        });
        assert.equal(status, 404, path);
    }
    const expect = await new Promise((resolve, reject) => {
        const req = http.request(baseApi + '/api/heartbeat', {
            method: 'POST',
            headers: { 'x-api-key': 'invalid', expect: '100-continue', 'content-length': 32, connection: 'close' }
        }, result => {
            result.resume();
            result.on('end', () => resolve(result.statusCode));
        });
        req.on('continue', () => { req.destroy(); reject(new Error('Ingress accepted a body before authentication')); });
        req.on('error', reject);
        req.setTimeout(4000, () => req.destroy(new Error('Ingress admission timed out')));
        req.flushHeaders();
    });
    assert.equal(expect, 401);
    stage = 'network membership and simulated edge client';
    const app = compose('ps', '-q', 'app');
    const ingress = compose('ps', '-q', 'ingress');
    assert.equal(docker('inspect', '--format', '{{.Config.User}}', app), 'node');
    assert.equal(docker('inspect', '--format', '{{.HostConfig.ReadonlyRootfs}}', app), 'true');
    docker('exec', app, 'node', '-e',
        "const f=require('node:fs'); for(const p of ['/usr/local/bin/npm','node_modules/npm/bin','node_modules/npm/node_modules','package-lock.json']) if(f.existsSync(p)) process.exit(1)");
    const networks = JSON.parse(docker('inspect', '--format', '{{json .NetworkSettings.Networks}}', app));
    assert.deepEqual(Object.keys(networks).sort(), [project + '_control', project + '_origin']);
    assert.equal(docker('network', 'inspect', '--format', '{{.Internal}}', project + '_origin'), 'true');
    docker('run', '--rm', '--network', project + '_edge', '--entrypoint', 'node', '--env', 'API_KEY', image, '-e',
        "const a=require('node:assert/strict'); Promise.all([fetch('http://ingress:8080/api/heartbeat',{headers:{'x-api-key':process.env.API_KEY}}).then(r=>a.equal(r.status,200)),fetch('http://ingress:8080/manage/endpoints').then(r=>a.equal(r.status,404)),fetch('http://ingress:8080/api/auth/challenge',{method:'POST',headers:{'content-type':'application/json'},body:'{}'}).then(r=>a.equal(r.status,400)),a.rejects(fetch('http://app:1880/health',{signal:AbortSignal.timeout(2500)})),a.rejects(fetch('http://ingress:8081/health',{signal:AbortSignal.timeout(2500)}))]).catch(e=>{console.error(e);process.exit(1)})");
    stage = 'origin interruption and ingress recovery';
    compose('stop', 'app');
    await health(ingress, 'unhealthy');
    assert.equal((await request('/api/heartbeat')).status, 502);
    assert.equal((await fetch(baseApi + '/manage/endpoints')).status, 404);
    compose('start', 'app');
    await health(ingress, 'healthy');
    assert.equal(compose('ps', '-q', 'ingress'), ingress);
    assert.deepEqual(await (await request('/api/heartbeat')).json(), { ok: true });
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
    stage = 'Smarta sensor registry and ingress';
    const factoryDevice = '02' + randomBytes(5).toString('hex');
    const factoryRecord = { device: factoryDevice, serial: 'CONTAINER-' + randomBytes(4).toString('hex'),
        product: 257, hardware_revision: 'test', candidate_key: randomBytes(16).toString('hex') };
    await manage('/sensors/config', 'PUT', { enabled: true });
    const reserved = await manage('/factory/sensors/' + factoryDevice, 'PUT', factoryRecord);
    assert.equal(reserved.factory_key, factoryRecord.candidate_key);
    await manage('/factory/sensors/' + factoryDevice + '/completion', 'PUT', factoryRecord);
    const sensorView = await manage('/sensors');
    assert.equal(sensorView.sensors[0].state, 'registered');
    assert.ok(!JSON.stringify(sensorView).includes(factoryRecord.candidate_key));
    const builtInHeartbeat = await request('/api/heartbeat', { method: 'POST', body: JSON.stringify({}),
        headers: { 'x-api-key': '', authorization: 'Bearer ' + deviceToken, 'content-type': 'application/json' } });
    assert.equal(builtInHeartbeat.status, 200);
    assert.equal((await builtInHeartbeat.json()).sensor_sync.version, 1);
    stage = 'sensor firmware upload and first ingress chunk';
    const completeFirmwareTransfer = process.env.TEST_SENSOR_FIRMWARE_IMAGE &&
        await prepareFirmwareTransfer(process.env.TEST_SENSOR_FIRMWARE_IMAGE, factoryRecord, deviceToken);
    stage = 'container replacement';
    compose('up', '-d', '--force-recreate', '--wait', '--wait-timeout', '90', '--pull', 'never', 'app', 'ingress');
    assert.notEqual(compose('ps', '-q', 'app'), app);
    assert.equal(await (await request('/api/persist')).text(), 'persisted');
    assert.equal((await request('/api/ping')).status, 404);
    assert.deepEqual(Buffer.from(await (await request('/api/example-binary')).arrayBuffer()), bytes);
    assert.ok((await manage('/history?search=persisted')).length);
    assert.deepEqual(await (await deviceCall(deviceToken)).json(), { device: 'Container device' });
    assert.equal((await manage('/devices/' + deviceId)).status, 'approved');
    assert.equal((await deviceCall(await deviceLogin())).status, 200);
    const retainedFactory = await manage('/factory/sensors/' + factoryDevice, 'PUT', factoryRecord);
    assert.equal(retainedFactory.factory_key, factoryRecord.candidate_key);
    assert.equal(retainedFactory.state, 'registered');
    assert.equal((await manage('/sensors')).enabled, true);
    if (completeFirmwareTransfer) {
        stage = 'sensor firmware ingress after container replacement';
        await completeFirmwareTransfer();
    }
    await manage('/sensors/config', 'PUT', { enabled: false });
    console.log('Container acceptance passed: standalone Compose, isolated ingress, early authentication, device provisioning, origin recovery, binary delivery and volume replacement.');
} catch (error) {
    console.error('Container acceptance failed during ' + stage);
    console.error(compose('logs', '--no-color', '--tail', '40'));
    throw error;
} finally {
    compose('down', '-v');
    await rm(directory, { recursive: true, force: true });
}
