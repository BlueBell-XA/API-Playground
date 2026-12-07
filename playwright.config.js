'use strict';

const { randomBytes } = require('node:crypto');
const { defineConfig } = require('@playwright/test');

const token = () => randomBytes(24).toString('hex');
process.env.ADMIN_USERNAME ||= 'browser-test';
process.env.ADMIN_PASSWORD ||= token();
process.env.API_KEY ||= token();
process.env.NODE_RED_CREDENTIAL_SECRET ||= token();
process.env.BROWSER_DATA_DIR ||= '.runtime-check/browser-' + randomBytes(6).toString('hex');
const env = {
    ...process.env,
    APP_ADMIN_PORT: '18782',
    APP_API_PORT: '18783',
    DATA_DIR: process.env.BROWSER_DATA_DIR
};
process.env.BROWSER_API_KEY = env.API_KEY;

module.exports = defineConfig({
    testDir: 'browser-tests',
    testMatch: '*.spec.js',
    workers: 1,
    timeout: 45000,
    use: {
        browserName: 'chromium',
        viewport: { width: 1440, height: 950 },
        baseURL: process.env.PLAYGROUND_ADMIN_URL || 'http://127.0.0.1:18782',
        httpCredentials: { username: env.ADMIN_USERNAME, password: env.ADMIN_PASSWORD },
        screenshot: 'only-on-failure'
    },
    webServer: process.env.PLAYGROUND_ADMIN_URL ? undefined : {
        command: 'node src/server.js',
        url: 'http://127.0.0.1:18782/health',
        env,
        timeout: 35000,
        reuseExistingServer: false
    }
});
