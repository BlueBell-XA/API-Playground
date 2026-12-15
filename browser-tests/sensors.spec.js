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
