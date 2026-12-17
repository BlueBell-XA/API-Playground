'use strict';

const { test, expect } = require('@playwright/test');
const { randomBytes } = require('node:crypto');

test('registers a private factory bundle, admits a schema and explicitly authorises a Gateway', async ({ page, request }) => {
    const gateway = randomBytes(32).toString('hex');
    const device = '02' + randomBytes(5).toString('hex');
    const factory = { device, serial: 'BROWSER-' + randomBytes(4).toString('hex'), product: 257,
        hardware_revision: 'test', candidate_key: randomBytes(16).toString('hex') };
    const schema = { type: 'schema', product: 257, schema: 1, length: 2,
        fields: [{ id: 257, kind: 0, unit: 1, bit: 0, bits: 16, order: 1, signed: 0,
            scale: 1, offset: 0, divisor: 1, min: 150, max: 40000, unavailable: 65535 }] };
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    const registered = await request.post('/manage/devices', { headers: { 'x-playground-action': '1' },
        data: { provisioning: gateway, name: 'Sensor test Gateway', approve: true } });
    expect(registered.ok()).toBeTruthy();
    await page.goto('/dashboard/sensors');
    await expect(page.getByRole('heading', { name: 'Smarta Sensors', exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Enable sensor service', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Disable sensor service', exact: true })).toBeVisible();
    await page.getByLabel('Factory registration JSON').setInputFiles({ name: 'portal-registration.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(factory)) });
    await expect(page.getByRole('heading', { name: factory.serial, exact: true })).toBeVisible();
    await expect(page.locator('main.pg')).not.toContainText(factory.candidate_key);
    page.once('dialog', dialog => dialog.accept());
    await page.getByRole('button', { name: 'Mark factory partition programmed', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Mark factory partition programmed', exact: true })).toHaveCount(0);
    await page.getByLabel('Admit schema JSON').setInputFiles({ name: 'schema.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(schema)) });
    await expect(page.getByText('Product 257 · schema 1 · 1 fields', { exact: true })).toBeVisible();
    await page.getByRole('combobox', { name: 'Sensor', exact: true }).selectOption(device);
    await page.getByRole('combobox', { name: 'Gateway', exact: true }).selectOption(gateway);
    await page.getByLabel('Asset name', { exact: true }).fill('Test tank');
    await page.getByRole('button', { name: 'Authorise pairing', exact: true }).click();
    await expect(page.getByText(/Asset: Test tank/)).toBeVisible();
    await expect(page.getByRole('button', { name: 'Revoke sensor', exact: true })).toBeVisible();
    page.once('dialog', dialog => dialog.accept());
    await page.getByRole('button', { name: 'Revoke sensor', exact: true }).click();
    await expect(page.getByText('Revocation queued', { exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Disable sensor service', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Enable sensor service', exact: true })).toBeVisible();
    await expect(page.locator('main.pg')).not.toContainText(factory.candidate_key);
    expect(errors).toEqual([]);
});

test('keeps confirmed sensor thresholds and calibration when editing the interval', async ({ page }) => {
    const gateway = randomBytes(32).toString('hex');
    const device = '02' + randomBytes(5).toString('hex');
    const target = { device, generation: 3 };
    const sensor = { ...target, gateway, serial: 'Radar settings bench', status: 'authorised' };
    const settings = { interval_s: 120, threshold: { field: 1, low: 4000, high: 6000 },
        settings: [{ id: 1, value: -25 }, { id: 2, value: 7 }] };
    const inventory = { ...target, requested: 5, applied: 5, interval: 120, configuration: settings };
    await page.route('**/manage/devices', route => route.fulfill({ json: [{ id: gateway, name: 'Gateway settings bench', status: 'approved' }] }));
    await page.route('**/manage/sensors', route => route.fulfill({ json: { enabled: true, remote_enabled: true,
        sensors: [sensor], schemas: [], operations: [], readings: [],
        gateways: [{ gateway, registrations: [target] }] } }));
    await page.route('**/manage/remote-management/' + gateway, route => route.fulfill({ json: {
        gateway: { ready: true, requested: 2, applied: 2, config_error: 'none' },
        inventory: [inventory], commands: [], metrics: []
    } }));
    await page.route('**/manage/remote-management/' + gateway + '/commands',
        route => route.fulfill({ json: { id: '0000000000000001' } }));

    await page.goto('/dashboard/sensors');
    await page.getByRole('combobox', { name: 'Management Gateway', exact: true }).selectOption(gateway);
    await page.getByRole('combobox', { name: 'Target', exact: true }).selectOption(device);
    const command = page.getByRole('combobox', { name: 'Command', exact: true });
    await command.selectOption('sensor.configure');
    const interval = page.getByRole('spinbutton', { name: 'Reporting interval (s)', exact: true });
    await expect(interval).toHaveValue('120');
    await interval.fill('180');
    const posting = page.waitForRequest(request => request.method() === 'POST' &&
        request.url().endsWith('/remote-management/' + gateway + '/commands'));
    await page.getByRole('button', { name: 'Queue command', exact: true }).click();
    expect((await posting).postDataJSON()).toMatchObject({
        type: 'sensor.configure', target, arguments: { ...settings, interval_s: 180 }
    });

    inventory.applied = 6;
    inventory.configuration = null;
    await page.getByRole('button', { name: 'Refresh', exact: true }).click();
    await expect(page.getByText(/confirmed 6/)).toBeVisible();
    await command.selectOption('sensor.information');
    await command.selectOption('sensor.configure');
    await expect(interval).toHaveValue('');
    await expect(page.getByText('Run Read configuration to retrieve the confirmed settings', { exact: false })).toBeVisible();
});
