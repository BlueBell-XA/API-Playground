'use strict';

const { mkdir } = require('node:fs/promises');
const { test, expect } = require('@playwright/test');
const { createHash, generateKeyPairSync, randomUUID, sign } = require('node:crypto');

const api = process.env.PLAYGROUND_API_URL || 'http://127.0.0.1:18783';
const key = process.env.BROWSER_API_KEY;
const synthetic = Buffer.from(Array.from({ length: 1027 }, (_, i) => i % 253));

test('manages rules, captures traffic, distributes binary and responds manually through FlowFuse', async ({ page, request }) => {
    const id = randomUUID().slice(0, 8);
    const path = '/api/browser-' + id;
    const credentials = { 'x-api-key': key };
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.goto('/dashboard/overview');
    await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible();
    await expect(page.getByText('Active endpoints', { exact: true })).toBeVisible();

    await page.goto('/dashboard/endpoints');
    await page.getByRole('button', { name: 'New endpoint' }).click();
    await page.getByLabel('Display name', { exact: true }).fill('Synthetic browser rule');
    await page.getByLabel('Path', { exact: true }).fill(path);
    await page.getByLabel('Response body', { exact: true }).fill('{"ok":true}');
    await page.getByRole('button', { name: 'Save endpoint' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Endpoint saved' })).toBeVisible();
    const call = () => request.get(api + path, { headers: credentials });
    expect(await (await call()).json()).toEqual({ ok: true });
    await page.getByRole('button', { name: 'Disable', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Enable', exact: true })).toBeVisible();
    expect((await call()).status()).toBe(404);
    await page.getByRole('button', { name: 'Enable', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Disable', exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Send GET', exact: true }).click();
    await expect(page.getByText('Test request completed', { exact: true })).toBeVisible();

    const markup = '<em data-synthetic="true">Test content</em>';
    const query = new URLSearchParams({ note: markup, password: 'synthetic-secret' });
    await request.get(api + path + '?' + query, { headers: credentials });
    await page.goto('/dashboard/history');
    await page.getByLabel('Search', { exact: true }).fill(path);
    await page.getByRole('button', { name: 'Apply filters' }).click();
    await page.getByRole('button', { name: 'GET ' + path }).first().click();
    await expect(page.getByText('[REDACTED]', { exact: false }).first()).toBeVisible();
    await expect(page.locator('pre').filter({ hasText: 'Test content' })).toContainText('<em');
    await expect(page.locator('main.pg [data-synthetic]')).toHaveCount(0);
    await page.context().grantPermissions(['clipboard-read', 'clipboard-write']);
    await page.getByRole('button', { name: 'Copy cURL' }).click();
    await expect(page.getByText(/Redacted cURL copied/)).toBeVisible();
    const curl = await page.evaluate(() => navigator.clipboard.readText());
    expect(curl).toContain('api.example.invalid');
    expect(curl).not.toContain(key);
    expect(curl).not.toContain('synthetic-secret');
    await page.getByLabel('Direction').selectOption('response');
    await expect(page.locator('pre').last()).toContainText('"ok": true');

    await page.goto('/dashboard/files');
    await page.getByLabel('Choose a file').setInputFiles({ name: 'synthetic.bin', mimeType: 'application/octet-stream', buffer: synthetic });
    await page.getByRole('button', { name: 'Upload', exact: true }).click();
    await expect(page.getByText('File uploaded and checksummed')).toBeVisible();
    await expect(page.getByText('CRC32', { exact: true })).toBeVisible();
    const download = page.waitForEvent('download');
    await page.getByRole('link', { name: 'Download', exact: true }).click();
    expect((await download).suggestedFilename()).toBe('synthetic.bin');
    await page.getByRole('button', { name: 'Create distribution examples' }).click();
    await expect(page.getByText('Distribution examples added on Endpoints')).toBeVisible();
    expect(await (await request.get(api + '/api/example-binary', { headers: credentials })).body()).toEqual(synthetic);

    await page.goto('/dashboard/endpoints');
    await page.getByRole('button', { name: new RegExp(path) }).click();
    await page.getByRole('combobox', { name: 'Mode', exact: true }).selectOption('manual');
    await page.getByRole('button', { name: 'Save endpoint' }).click();
    await expect(page.getByText('Endpoint saved')).toBeVisible();
    const waiting = call();
    await page.goto('/dashboard/pending');
    await page.getByRole('button', { name: new RegExp(path) }).click();
    await page.getByLabel('Status', { exact: true }).fill('202');
    await page.getByLabel('Body', { exact: true }).fill('{"manual":true}');
    await page.getByRole('button', { name: 'Send response' }).click();
    await expect(page.getByText('Response written to the client connection')).toBeVisible();
    const delivered = await waiting;
    expect(delivered.status()).toBe(202);
    expect(await delivered.json()).toEqual({ manual: true });

    await page.goto('/dashboard/settings');
    await expect(page.getByRole('heading', { name: 'Deployment and security' })).toBeVisible();
    const config = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Export JSON' }).click();
    expect((await config).suggestedFilename()).toBe('playground-config-v1.json');

    if (process.env.SCREENSHOT_DIR) {
        await mkdir(process.env.SCREENSHOT_DIR, { recursive: true });
        for (const section of ['overview', 'endpoints', 'history', 'files', 'pending', 'devices', 'settings']) {
            await page.goto('/dashboard/' + section);
            await expect(page.locator('main.pg h1')).toBeVisible();
            if (section === 'endpoints') await page.getByRole('button', { name: new RegExp(path) }).click();
            if (section === 'history') await page.getByRole('button', { name: new RegExp(path) }).first().click();
            if (section === 'files') await page.getByRole('button', { name: /synthetic.bin/ }).click();
            if (section === 'overview') await expect(page.getByText('Active endpoints')).toBeVisible();
            await page.screenshot({ path: process.env.SCREENSHOT_DIR + '/' + section + '.png', animations: 'disabled' });
        }
    }
    await page.setViewportSize({ width: 390, height: 844 });
    for (const section of ['overview', 'endpoints', 'history', 'files', 'pending', 'devices', 'settings']) {
        await page.goto('/dashboard/' + section);
        await expect(page.locator('main.pg h1')).toBeVisible();
        expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
    }
    expect(errors).toEqual([]);
});

// A synthetic device generated for this run, following docs/device-authentication.md.
function syntheticDevice() {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const der = publicKey.export({ format: 'der', type: 'spki' });
    const id = createHash('sha256').update(der).digest('hex');
    const post = (request, path, data) => request.post(api + '/api/auth/' + path, { data, headers: { 'content-type': 'application/json' } });
    return {
        id,
        poll: request => post(request, 'challenge', { protocol_version: 1, device_id: id, public_key: der.toString('base64url'), model: 'Synthetic bench unit' }),
        async login(request) {
            const challenge = await (await this.poll(request)).json();
            const message = Buffer.from(['API-PLAYGROUND-AUTH-V1', id, challenge.challenge_id, challenge.nonce].join('\n'), 'utf8');
            const signature = sign('sha256', message, { key: privateKey, dsaEncoding: 'der' }).toString('base64url');
            const reply = await post(request, 'verify', { protocol_version: 1, device_id: id, challenge_id: challenge.challenge_id, signature });
            expect(reply.status()).toBe(200);
            return (await reply.json()).access_token;
        }
    };
}

test('provisions, approves, revokes and filters a polling device through the Devices page', async ({ page, request }) => {
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('dialog', dialog => dialog.accept());
    const device = syntheticDevice();
    const name = 'Synthetic bench ' + randomUUID().slice(0, 6);
    expect((await device.poll(request)).status()).toBe(202);

    await page.goto('/dashboard/devices');
    await expect(page.getByRole('heading', { name: 'Devices', exact: true })).toBeVisible();
    await expect(page.getByText(device.id.slice(0, 16) + '…')).toBeVisible();
    await page.getByLabel('Provisioning QR text or fingerprint').fill('APG2:' + device.id);
    await expect(page.getByRole('button', { name: 'Register device' })).toBeDisabled();
    await page.getByLabel('Provisioning QR text or fingerprint').fill('APG1:' + device.id);
    await page.getByLabel('Friendly name', { exact: true }).first().fill(name);
    await page.getByLabel('Approve now').uncheck();
    await page.getByRole('button', { name: 'Register device' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Device registered' })).toBeVisible();
    await expect(page.getByText('Awaiting approval').first()).toBeVisible();
    expect((await device.poll(request)).status()).toBe(202);

    await page.getByRole('button', { name: 'Approve device' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Device approved' })).toBeVisible();
    await expect(page.getByText('Approved, never authenticated').first()).toBeVisible();
    const token = await device.login(request);
    await expect(page.getByText('Authenticated recently').first()).toBeVisible();
    await expect(page.getByText('Synthetic bench unit')).toBeVisible();
    expect(await page.locator('main.pg').innerText()).not.toContain(token);

    const path = '/api/device-' + randomUUID().slice(0, 8);
    await page.goto('/dashboard/endpoints');
    await page.getByRole('button', { name: 'New endpoint' }).click();
    await page.getByLabel('Display name', { exact: true }).fill('Synthetic device rule');
    await page.getByLabel('Path', { exact: true }).fill(path);
    await page.getByLabel('API authentication').selectOption('device');
    await page.getByLabel('Response body', { exact: true }).fill('{"device":{{json:device.name}}}');
    await page.getByRole('button', { name: 'Save endpoint' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Endpoint saved' })).toBeVisible();
    const call = value => request.get(api + path, { headers: { authorization: 'Bearer ' + value } });
    expect(await (await call(token)).json()).toEqual({ device: name });
    expect((await request.get(api + path, { headers: { 'x-api-key': key } })).status()).toBe(401);
    await page.getByLabel('API authentication').selectOption('key-or-device');
    await page.getByRole('button', { name: 'Save endpoint' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Endpoint saved' })).toBeVisible();
    expect((await request.get(api + path, { headers: { 'x-api-key': key } })).status()).toBe(200);

    await page.goto('/dashboard/history');
    await page.getByLabel('Authenticated device').selectOption({ label: name });
    await page.getByRole('button', { name: 'Apply filters' }).click();
    await expect(page.getByRole('button', { name: new RegExp('GET ' + path) })).toHaveCount(1);
    await page.getByRole('button', { name: new RegExp('GET ' + path) }).click();
    await expect(page.getByText(name + ' · ' + device.id)).toBeVisible();

    await page.goto('/dashboard/devices');
    await page.getByRole('button', { name: new RegExp(name) }).click();
    await expect(page.getByRole('heading', { name: 'Recent requests from this device' })).toBeVisible();
    await expect(page.locator('main.pg code').filter({ hasText: path })).toBeVisible();
    await page.getByRole('button', { name: 'Revoke device' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Device revoked' })).toBeVisible();
    await expect(page.getByText('Revoked', { exact: true }).first()).toBeVisible();
    expect((await call(token)).status()).toBe(401);
    expect((await device.poll(request)).status()).toBe(403);
    await page.getByRole('button', { name: 'Re-enable device' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Device re-enabled' })).toBeVisible();
    expect((await call(await device.login(request))).status()).toBe(200);
    if (process.env.SCREENSHOT_DIR) {
        await expect(page.getByText('· 2 total')).toBeVisible();
        await page.locator('main.pg h1').scrollIntoViewIfNeeded();
        await page.screenshot({ path: process.env.SCREENSHOT_DIR + '/devices.png', animations: 'disabled' });
    }
    expect(errors).toEqual([]);
});

test('queues and displays an authenticated Gateway configuration on the Sensors dashboard', async ({ page, request }) => {
    const device = syntheticDevice();
    const name = 'Management bench ' + randomUUID().slice(0, 6);
    const headers = { 'x-playground-action': '1' };
    expect((await request.post('/manage/devices', { headers,
        data: { provisioning: device.id, name, approve: true } })).ok()).toBeTruthy();
    await page.goto('/dashboard/sensors');
    await page.getByRole('button', { name: 'Enable sensor service', exact: true }).click();
    await page.getByRole('button', { name: 'Enable remote management', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Disable remote management', exact: true })).toBeVisible();
    const token = await device.login(request);
    const post = (route, data) => request.post(api + '/api/' + route, { data, headers: { authorization: 'Bearer ' + token } });
    const status = { version: 1, storage_ready: true, accepted_through: '0000000000000000',
        requested_version: 0, applied_version: 0, config_error: 'none' };
    const heartbeat = data => post('heartbeat', { management: { ...status, ...data } });
    expect((await (await heartbeat()).json()).management.result_upload).toBe(true);
    await page.getByRole('combobox', { name: 'Management Gateway', exact: true }).selectOption(device.id);
    await page.getByRole('combobox', { name: 'Command', exact: true }).selectOption('gateway.configure');
    await page.getByLabel('Operational telemetry interval (s)', { exact: true }).fill('90');
    await page.getByRole('combobox', { name: 'Startup sound', exact: true }).selectOption({ label: 'Off' });
    await page.getByRole('combobox', { name: 'Button sound', exact: true }).selectOption({ label: 'On' });
    await page.getByRole('combobox', { name: 'Alert sounds', exact: true }).selectOption({ label: 'On' });
    await page.getByRole('button', { name: 'Queue command', exact: true }).click();
    await expect(page.getByText('Command queued', { exact: true })).toBeVisible();
    const [command] = (await (await heartbeat()).json()).commands;
    expect(command.type).toBe('gateway.configure');
    expect(command.parameters.arguments.metrics_interval_s).toBe(90);
    expect(command.parameters.arguments.sound_startup).toBe(false);
    const completed = { id: command.id, state: 'completed', error: 'none', attempts: 1, phases: 22,
        result: { requested_version: 1, applied_version: 1, ...command.parameters.arguments } };
    const result = await (await post('command-results', { version: 1, command_results: [completed] })).json();
    expect(result.receipts).toEqual([{ id: command.id, state: 'completed' }]);
    expect((await heartbeat({ accepted_through: command.id, requested_version: 1, applied_version: 1 })).ok()).toBeTruthy();
    await expect(page.getByText('Gateway configuration · requested 1 · confirmed 1', { exact: true })).toBeVisible();
    await expect(page.getByText(/gateway.configure · Gateway · completed/)).toBeVisible();
    const commandSelect = page.getByRole('combobox', { name: 'Command', exact: true });
    await commandSelect.selectOption('gateway.status');
    await commandSelect.selectOption('gateway.configure');
    const interval = page.getByLabel('Operational telemetry interval (s)', { exact: true });
    const startup = page.getByRole('combobox', { name: 'Startup sound', exact: true });
    await expect(interval).toHaveValue('90');
    await expect(startup.locator('option:checked')).toHaveText('Off');
    await interval.fill('180');
    await page.getByRole('button', { name: 'Refresh', exact: true }).click();
    await expect(interval).toHaveValue('180');
    await interval.fill('90');
    await page.getByRole('combobox', { name: 'Button sound', exact: true }).selectOption({ label: 'Off' });
    await page.getByRole('button', { name: 'Queue command', exact: true }).click();
    await expect(page.getByText('Command queued', { exact: true })).toBeVisible();
    const confirmed = { accepted_through: command.id, requested_version: 1, applied_version: 1 };
    const [soundChange] = (await (await heartbeat(confirmed)).json()).commands;
    expect(soundChange.parameters.arguments).toEqual({ ...command.parameters.arguments, sound_button: false });
    const newer = { accepted_through: soundChange.id, requested_version: 2, applied_version: 2 };
    expect((await heartbeat(newer)).ok()).toBeTruthy();
    await expect(page.getByText('Gateway configuration · requested 2 · confirmed 2', { exact: true })).toBeVisible();
    await commandSelect.selectOption('gateway.status');
    await commandSelect.selectOption('gateway.configure');
    await expect(interval).toHaveValue('');
    await expect(startup).toHaveValue('');
    await expect(page.getByText('Run Read configuration to retrieve the confirmed settings', { exact: false })).toBeVisible();
    await page.getByLabel('Gateway OTA version', { exact: true }).fill('2.3.4');
    page.once('dialog', dialog => dialog.accept());
    await page.getByRole('button', { name: 'Assign Gateway firmware', exact: true }).click();
    await expect(page.getByText('Assigned Gateway OTA version 2.3.4', { exact: true })).toBeVisible();
    const otaReply = await heartbeat(newer);
    expect((await otaReply.json()).desired_state).toEqual({ firmware_version: '2.3.4' });
    expect((await request.put('/manage/remote-management/config', { headers, data: { enabled: false } })).ok()).toBeTruthy();
    expect((await request.put('/manage/sensors/config', { headers, data: { enabled: false } })).ok()).toBeTruthy();
});
