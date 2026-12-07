'use strict';

const { resolve } = require('node:path');

const settingsSpec = {
    retentionDays: ['LOG_RETENTION_DAYS', 7, 1, 90],
    maxEntries: ['LOG_MAX_ENTRIES', 5000, 10, 100000],
    logBodyBytes: ['LOG_MAX_BODY_BYTES', 4096, 0, 65536],
    uploadBytes: ['MAX_UPLOAD_BYTES', 32 * 1024 ** 2, 1, 256 * 1024 ** 2],
    chunkBytes: ['MAX_CHUNK_BYTES', 256 * 1024, 1, 4 * 1024 ** 2]
};

function integer(value, name, min, max) {
    if (!Number.isSafeInteger(value) || value < min || value > max) {
        throw new Error(`${name} must be an integer from ${min} to ${max}`);
    }
    return value;
}

const apiHttpOptions = { requestTimeout: 30000, headersTimeout: 10000, connectionsCheckingInterval: 1000, keepAliveTimeout: 5000, maxHeaderSize: 16384 };

function loadConfig(env = process.env) {
    function number(name, fallback, min, max) {
        return integer(env[name] === undefined ? fallback : Number(env[name]), name, min, max);
    }
    function secret(name, min, pattern = /^[\x21-\x7e]+$/) {
        const value = env[name];
        if (!value || value.length < min || value.length > 512 || !pattern.test(value)) {
            throw new Error(`${name} is required and must contain ${min}–512 supported characters`);
        }
        return value;
    }
    const auth = env.API_AUTH_ENABLED ?? 'true';
    if (!['true', 'false'].includes(auth)) throw new Error('API_AUTH_ENABLED must be true or false');
    const config = {
        adminUser: secret('ADMIN_USERNAME', 1, /^[a-zA-Z0-9_.@-]+$/),
        adminPassword: secret('ADMIN_PASSWORD', 12),
        credentialSecret: secret('NODE_RED_CREDENTIAL_SECRET', 32),
        apiKey: auth === 'true' || env.API_KEY ? secret('API_KEY', 16) : '',
        apiAuth: auth === 'true',
        adminPort: number('APP_ADMIN_PORT', 1880, 1, 65535),
        apiPort: number('APP_API_PORT', 8080, 1, 65535),
        requestBytes: number('MAX_REQUEST_BYTES', 1024 ** 2, 1, 16 * 1024 ** 2),
        pendingLimit: number('MAX_PENDING_REQUESTS', 16, 1, 128),
        delayLimit: number('MAX_RESPONSE_DELAY_MS', 30000, 0, 120000),
        concurrent: number('MAX_CONCURRENT_REQUESTS', 48, 2, 256),
        rateLimit: number('MAX_REQUESTS_PER_MINUTE', 1200, 1, 60000),
        anonymousRateLimit: number('MAX_ANONYMOUS_REQUESTS_PER_MINUTE', 120, 1, 60000),
        maxFiles: number('MAX_STORED_FILE_BYTES', 1024 ** 3, 1, 1024 ** 4),
        dataDir: resolve(env.DATA_DIR || './data'),
        defaults: { redacted: [], variables: {} }
    };
    if (config.adminPort === config.apiPort) throw new Error('Application ports must differ');
    for (const [key, [name, fallback, min, max]] of Object.entries(settingsSpec)) {
        config.defaults[key] = number(name, fallback, min, max);
    }
    return config;
}

module.exports = { apiHttpOptions, integer, loadConfig, settingsSpec };
