'use strict';

const { validateHeaderName, validateHeaderValue } = require('node:http');
const { integer, settingsSpec } = require('./config');

const authModes = ['inherit', 'none', 'required', 'device', 'key-or-device'];
// /api/auth/ belongs to built-in device authentication. Compare case-insensitively so no rule resembles it.
const reservedNamespace = path => path.split('/')[2]?.toLowerCase() === 'auth';

const methods = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];
const modes = ['json', 'text', 'xml', 'html', 'binary', 'file', 'chunk', 'empty', 'sequence', 'random', 'manual'];
const contentTypes = { json: 'application/json', text: 'text/plain', xml: 'application/xml', html: 'text/html', binary: 'application/octet-stream', file: 'application/octet-stream', chunk: 'application/octet-stream' };
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const reserved = /^(?:content-length|transfer-encoding|connection|upgrade|trailer|te|keep-alive|proxy-connection|content-range|accept-ranges|proxy-authenticate|cache-control)$/i;

function check(condition, message) {
    if (!condition) throw new Error(message);
}

function object(value, label) {
    check(value !== null && typeof value === 'object' && !Array.isArray(value), label + ' must be an object');
    return value;
}

function string(value, label, max) {
    check(typeof value === 'string' && value.length <= max, label + ' must be text up to ' + max + ' characters');
    return value;
}

function choice(value, options, label) {
    check(options.includes(value), 'Invalid ' + label);
    return value;
}

function strings(value, label) {
    const entries = Object.entries(object(value, label));
    check(entries.length <= 64, label + ' has too many fields');
    return Object.fromEntries(entries.map(([key, item]) => [string(key, label, 128), string(item, label, 4096)]));
}

function headers(input) {
    const entries = Object.entries(strings(input, 'Headers'));
    return Object.fromEntries(entries.map(([name, value]) => {
        validateHeaderName(name);
        validateHeaderValue(name, value);
        check(!reserved.test(name), 'Reserved header: ' + name);
        return [name.toLowerCase(), value];
    }));
}

function response(input, config, depth = 0) {
    object(input, 'Response');
    const simpleModes = depth === 2 ? modes.slice(0, 8) : depth === 1 ? modes.slice(0, 10) : modes;
    const mode = choice(input.mode ?? 'json', simpleModes, 'response mode');
    const body = string(input.body ?? '', 'Response body', 262144);
    if (mode === 'binary') check(/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(body), 'Binary body must be base64');
    const contentType = string(input.contentType ?? '', 'Content type', 256);
    if (contentType) validateHeaderValue('content-type', contentType);
    const result = {
        mode, body, contentType, headers: headers(input.headers ?? {}),
        status: integer(input.status ?? 200, 'Status', 200, 599),
        delayMs: integer(input.delayMs ?? 0, 'Delay', 0, config.delayLimit)
    };
    if (input.fileId) {
        check(typeof input.fileId === 'string' && uuid.test(input.fileId), 'Invalid file identifier');
        result.fileId = input.fileId;
    }
    if (['file', 'chunk'].includes(mode)) check(result.fileId, 'A file must be selected');
    if (mode === 'chunk' || result.fileId) {
        result.chunkSize = integer(input.chunkSize ?? Math.min(1024, config.defaults.chunkBytes), 'Chunk size', 1, settingsSpec.chunkBytes[3]);
    }
    if (mode === 'chunk') {
        result.chunkMode = choice(input.chunkMode ?? 'index', ['index', 'offset'], 'chunk mode');
        result.encoding = choice(input.encoding ?? 'binary', ['binary', 'base64', 'json'], 'chunk encoding');
        for (const key of ['index', 'offset', 'length']) {
            const param = string(input[key + 'Param'] ?? key, key + ' parameter', 64);
            check(/^[\w-]+$/.test(param), 'Invalid chunk parameter name');
            result[key + 'Param'] = param;
        }
        check(result.offsetParam !== result.lengthParam, 'Offset and length parameter names must differ');
    }
    if (mode === 'sequence' || mode === 'random') {
        check(Array.isArray(input.steps) && input.steps.length >= 1 && input.steps.length <= 24, 'Provide 1–24 response steps');
        result.steps = input.steps.map(step => response(step, config, 2));
        result.repeat = integer(input.repeat ?? 1, 'Response repeats', 1, 10000);
    }
    if (mode === 'manual') {
        result.timeoutMs = integer(input.timeoutMs ?? 15000, 'Manual timeout', 100, 120000);
        result.fallback = response(input.fallback ?? { status: 504, mode: 'empty' }, config, 2);
    }
    return result;
}

function validPath(path) {
    return typeof path === 'string' && path.length <= 1024 && path.startsWith('/api/') &&
        !/[%\\?#\x00-\x1f\x7f]/.test(path) && path.split('/').slice(2).every(part => part && part !== '.' && part !== '..');
}

function endpoint(input, config) {
    object(input, 'Endpoint');
    const path = input.path;
    check(validPath(path), 'Use a path below /api/ without empty or dot segments');
    check(!reservedNamespace(path), 'The /api/auth/ namespace is reserved for device authentication');
    const parts = path.split('/');
    const params = new Set();
    for (const [index, part] of parts.entries()) {
        if (!/^[:*]/.test(part)) continue;
        const name = part.slice(1);
        check(/^[A-Za-z][\w-]*$/.test(name) && !params.has(name), 'Invalid or duplicate path parameter');
        check(!part.startsWith('*') || index === parts.length - 1, 'Wildcard must be the final path segment');
        params.add(name);
    }
    const match = object(input.match ?? {}, 'Matching conditions');
    const query = strings(match.query ?? {}, 'Query');
    const requestHeaders = strings(match.headers ?? {}, 'Request headers');
    const body = object(match.json ?? {}, 'JSON body conditions');
    check(Object.keys(body).length <= 64, 'Too many JSON conditions');
    for (const value of Object.values(body)) check(value === null || ['string', 'number', 'boolean'].includes(typeof value), 'JSON conditions must use scalar values');
    const name = string(input.name, 'Display name', 120).trim();
    check(name, 'Display name is required');
    check(input.enabled === undefined || typeof input.enabled === 'boolean', 'Enabled must be a boolean');
    const auth = choice(input.auth ?? 'inherit', authModes, 'authentication mode');
    check(auth !== 'required' || config.apiKey, 'Set API_KEY at deployment before requiring authentication');
    const fault = object(input.fault ?? {}, 'Fault');
    const action = choice(fault.action ?? 'none', ['none', 'error', 'empty', 'malformed', 'content-type', 'truncate', 'corrupt', 'disconnect', 'no-response'], 'fault action');
    const numbers = fault.numbers ?? [];
    check(Array.isArray(numbers) && numbers.length <= 1000, 'Provide at most 1000 selected request numbers');
    const maxDelayMs = integer(fault.maxDelayMs ?? 0, 'Maximum random delay', 0, config.delayLimit);
    const minDelayMs = integer(fault.minDelayMs ?? 0, 'Minimum random delay', 0, maxDelayMs);
    const contentType = string(fault.contentType ?? 'text/plain', 'Fault content type', 256);
    validateHeaderValue('content-type', contentType);
    const result = {
        name, path, enabled: input.enabled ?? true, auth,
        method: choice(input.method, methods, 'HTTP method'),
        description: string(input.description ?? '', 'Description', 2048),
        tags: string(input.tags ?? '', 'Tags', 256),
        priority: integer(input.priority ?? 0, 'Priority', -10000, 10000),
        match: { query, headers: requestHeaders, json: body },
        response: response(input.response ?? {}, config),
        fault: {
            enabled: fault.enabled === true, action, minDelayMs, maxDelayMs,
            chance: integer(fault.chance ?? 100, 'Fault probability', 0, 100),
            every: integer(fault.every ?? 0, 'Fault interval', 0, 1000000),
            numbers: numbers.map(number => integer(number, 'Request number', 1, Number.MAX_SAFE_INTEGER)),
            status: integer(fault.status ?? 503, 'Fault status', 400, 599),
            body: string(fault.body ?? '', 'Fault body', 65536), contentType,
            bytes: integer(fault.bytes ?? 16, 'Truncation length', 0, settingsSpec.chunkBytes[3]),
            timeoutMs: integer(fault.timeoutMs ?? 15000, 'No-response wait', 100, 120000)
        }
    };
    if (match.raw !== undefined) result.match.raw = string(match.raw, 'Raw body condition', 262144);
    if (match.rawBase64 !== undefined) {
        const raw = string(match.rawBase64, 'Binary body condition', 262144);
        check(Buffer.from(raw, 'base64').toString('base64') === raw, 'Binary body condition must be canonical base64');
        result.match.rawBase64 = raw;
    }
    return result;
}

function settings(input, config) {
    const result = {};
    for (const [key, [, , min]] of Object.entries(settingsSpec)) {
        result[key] = integer(input[key], key, min, config.defaults[key]);
    }
    check(Array.isArray(input.redacted) && input.redacted.length <= 64, 'Redaction requires up to 64 field names');
    result.redacted = input.redacted.map(name => string(name, 'Redacted field', 128));
    result.variables = strings(input.variables, 'Test variables');
    return result;
}

function fileRefs(reply) {
    return [
        ...(reply.fileId ? [reply.fileId] : []),
        ...(reply.steps ?? []).flatMap(fileRefs),
        ...(reply.fallback ? fileRefs(reply.fallback) : [])
    ];
}

const examples = [
    ['Ping', 'GET', '/api/ping', '{"ok":true}'],
    ['Heartbeat', 'GET', '/api/heartbeat', '{"ok":true}'],
    ['Receive heartbeat', 'POST', '/api/heartbeat', '{"received":true}']
].map(([name, method, path, body]) => ({ name, method, path, response: { mode: 'json', body } }));

function distribution(fileId) {
    return [
        { name: 'Example binary download', method: 'GET', path: '/api/example-binary', response: { mode: 'file', fileId } },
        { name: 'Example binary chunk', method: 'GET', path: '/api/example-binary/chunk', response: { mode: 'chunk', fileId } },
        { name: 'Example binary metadata', method: 'GET', path: '/api/example-binary/metadata', response: { mode: 'json', fileId, body: '{"size":{{file.size}},"sha256":{{json:file.sha256}},"version":{{json:file.version}},"chunkSize":{{file.chunkSize}},"chunkCount":{{file.chunkCount}}}' } }
    ];
}

module.exports = { authModes, check, reservedNamespace, choice, contentTypes, distribution, endpoint, examples, fileRefs, methods, object, response, settings, string, uuid, validPath };
