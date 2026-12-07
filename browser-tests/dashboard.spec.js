'use strict';

const { mkdir } = require('node:fs/promises');
const { test, expect } = require('@playwright/test');
const { randomUUID } = require('node:crypto');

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
        for (const section of ['overview', 'endpoints', 'history', 'files', 'pending', 'settings']) {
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
    for (const section of ['overview', 'endpoints', 'history', 'files', 'pending', 'settings']) {
        await page.goto('/dashboard/' + section);
        await expect(page.locator('main.pg h1')).toBeVisible();
        expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
    }
    expect(errors).toEqual([]);
});
