'use strict';

const { unlink } = require('node:fs/promises');
const { integer } = require('./config');
const { HttpError, body, deploymentRedactor, parseJSON, parseTarget, sendJSON } = require('./http-utils');
const { download, metadata, upload } = require('./files');
const { fingerprintPattern, parseProvisioning } = require('./devices');
const { check, choice, distribution, endpoint, examples, fileRefs, object, reservedNamespace, response, settings, string, uuid } = require('./model');

const endpointLimit = 500;
const deviceLimit = 1000;
const recentSeconds = 300;

// Derived from recorded activity, never from token possession alone.
function deviceView(device, observedNow) {
    const now = Date.now();
    const recent = value => value && now - Date.parse(value) <= recentSeconds * 1000;
    let state;
    if (device.status === 'revoked') state = 'revoked';
    else if (device.status === 'pending') state = 'pending';
    else if (!device.lastAuthAt) state = 'never-authenticated';
    else if (recent(device.lastSeenAt) || recent(device.lastAuthAt)) state = 'active';
    else if (!device.activeTokens) state = 'no-token';
    else state = 'idle';
    const { publicKey, ...rest } = device;
    return {
        id: device.fingerprint, ...rest, state, publicKeyVerified: Boolean(publicKey),
        polling: Boolean(device.lastContactAt && now - Date.parse(device.lastContactAt) <= 30000),
        observed: Boolean(observedNow)
    };
}

function deviceName(value) {
    const name = string(value ?? '', 'Friendly name', 80).trim();
    check(!/[\x00-\x1f\x7f]/.test(name), 'Friendly name must not contain control characters');
    return name;
}
const jsonLimit = 4 * 1024 ** 2;
const key = rule => JSON.stringify([rule.method, rule.path, rule.name]);
const privacyWarning = 'Review before sharing: free-form text and binary data can contain sensitive information.';

function safeHistory(entry, scrub, limit) {
    const result = scrub.value(entry);
    if (entry.queryPairs) result.queryPairs = entry.queryPairs.flatMap(([name, value]) => Object.entries(scrub.value({ [name]: value })));
    for (const side of ['request', 'response']) {
        const key = side + 'Body';
        const preview = entry[key];
        delete result[key];
        if (!preview || !limit) continue;
        const binary = preview.format === 'hex';
        const bytes = Buffer.from(preview.data, binary ? 'hex' : 'utf8');
        const type = binary ? 'application/octet-stream' : (side === 'request' ? entry.requestType : entry.responseHeaders?.['content-type']) || 'text/plain';
        const value = scrub.preview(bytes, type, limit);
        result[key] = { ...value, truncated: preview.truncated || value.truncated };
    }
    return result;
}

function safeRule(rule, scrub) {
    function safeResponse(reply) {
        const response = scrub.value(reply);
        if (reply.mode === 'binary') response.body = scrub.binary(Buffer.from(reply.body, 'base64')).toString('base64');
        else if (reply.mode === 'json') {
            const parsed = parseJSON(reply.body);
            if (parsed !== undefined) {
                const safe = JSON.stringify(scrub.value(parsed));
                response.body = JSON.stringify(parsed) === safe ? reply.body : safe;
            }
        }
        if (reply.steps) response.steps = reply.steps.map(safeResponse);
        if (reply.fallback) response.fallback = safeResponse(reply.fallback);
        return response;
    }
    const result = scrub.value(rule);
    result.response = safeResponse(rule.response);
    if (rule.match.rawBase64 !== undefined) result.match.rawBase64 = scrub.binary(Buffer.from(rule.match.rawBase64, 'base64')).toString('base64');
    const raw = parseJSON(rule.match.raw);
    if (raw !== undefined) {
        const safe = JSON.stringify(scrub.value(raw));
        result.match.raw = JSON.stringify(raw) === safe ? rule.match.raw : safe;
    }
    return result;
}

function management(app, store, dispatcher, config, version) {
    let uploading = false;
    const route = (method, path, handler) => app[method]('/manage' + path, async (req, res) => {
        try {
            const result = await handler(req, res);
            if (!res.headersSent) sendJSON(res, res.statusCode || 200, result);
        } catch (error) {
            if (res.headersSent) { res.destroy(); return; }
            const known = error instanceof HttpError;
            if (error.status === 413) res.setHeader('connection', 'close');
            const safe = known || error.code === undefined || error.code === 'ERR_INVALID_CHAR' || error.code === 'ERR_INVALID_HTTP_TOKEN';
            if (!safe) console.error('Management operation failed');
            sendJSON(res, known ? error.status : safe ? 400 : 500, { error: safe ? error.message : 'Internal error' });
        }
    });
    async function json(req) {
        if (!/^application\/json(?:;|$)/i.test(req.headers['content-type'] || '')) throw new HttpError(415, 'Expected application/json');
        return object(parseJSON((await body(req, jsonLimit)).toString()), 'Request');
    }
    // Uses the same Basic authentication and same-origin mutation checks as
    // the rest of /manage. Registry views deliberately omit factory/session keys.
    route('get', '/sensors', () => dispatcher.sensors.view());
    route('put', '/remote-management/config', async req => dispatcher.sensors.remote.setEnabled((await json(req)).enabled));
    route('get', '/remote-management/:gateway', req => dispatcher.sensors.remote.view(req.params.gateway));
    route('put', '/remote-management/:gateway/firmware', async req =>
        dispatcher.sensors.remote.setFirmware(req.params.gateway, (await json(req)).firmware_version));
    route('post', '/remote-management/:gateway/commands', async req =>
        dispatcher.sensors.remote.enqueue(req.params.gateway, await json(req)));
    route('get', '/sensor-firmware/releases', () => dispatcher.sensors.firmware.releases());
    route('post', '/sensor-firmware/releases', async req => dispatcher.sensors.firmware.addRelease(await json(req)));
    route('get', '/sensor-firmware/:gateway/assignments', req =>
        dispatcher.sensors.firmware.assignments(req.params.gateway));
    route('post', '/sensor-firmware/:gateway/assignments', async req =>
        dispatcher.sensors.firmware.assign(req.params.gateway, await json(req)));
    route('post', '/sensor-firmware/:gateway/assignments/:id/cancel', req =>
        dispatcher.sensors.firmware.cancel(req.params.gateway, req.params.id));
    route('put', '/sensors/config', async req => dispatcher.sensors.setEnabled((await json(req)).enabled));
    route('put', '/sensor-sites/gateways/:gateway', async req => dispatcher.sensors.assignSite(req.params.gateway, await json(req)));
    route('post', '/sensor-sites/assets', async req => dispatcher.sensors.createAsset(await json(req)));
    route('put', '/factory/sensors/:device', async req => dispatcher.sensors.reserve(req.params.device, await json(req)));
    route('put', '/factory/sensors/:device/completion', async req => dispatcher.sensors.complete(req.params.device, await json(req)));
    route('post', '/sensor-schemas', async req => dispatcher.sensors.putSchema(await json(req)));
    route('put', '/sensors/:device/assignment', async req => dispatcher.sensors.assign(req.params.device, await json(req)));
    route('put', '/sensors/:device/asset', async req => dispatcher.sensors.linkAsset(req.params.device, await json(req)));
    route('post', '/sensors/:device/unlink', req => dispatcher.sensors.unlink(req.params.device));
    route('post', '/sensors/:device/revoke', req => dispatcher.sensors.revoke(req.params.device));
    const scrubber = () => deploymentRedactor(store.config(), config);
    function cleanEntries(entries) {
        const settings = store.config();
        const scrub = deploymentRedactor(settings, config);
        return entries.map(entry => safeHistory(entry, scrub, settings.logBodyBytes));
    }
    const getEndpoint = req => {
        const item = store.endpoint(Number(req.params.id));
        if (!item) throw new HttpError(404, 'Endpoint not found');
        return item;
    };
    const getFile = req => {
        const id = req.params.id;
        const file = uuid.test(id) && store.file(id);
        if (!file) throw new HttpError(404, 'File not found');
        return file;
    };
    const ensureRefs = reply => {
        for (const id of fileRefs(reply)) check(store.file(id), 'Missing file ' + id);
    };
    const create = item => {
        if (store.endpoints().length >= endpointLimit) throw new HttpError(409, 'Endpoint capacity reached');
        return store.endpoint(store.create(item));
    };

    route('get', '/overview', () => ({
        status: 'Ready', ...store.totals(), storageBytes: store.used(),
        activeEndpoints: store.endpoints().filter(item => item.enabled).length,
        uploadedFiles: store.files().length, pending: dispatcher.pending().length,
        recent: scrubber().value(store.history({ limit: 12 })), traffic: store.traffic()
    }));
    route('get', '/endpoints', () => store.endpoints());
    route('post', '/endpoints', async req => {
        const item = endpoint(await json(req), config);
        ensureRefs(item.response);
        return create(item);
    });
    route('put', '/endpoints/:id', async req => {
        const item = endpoint(await json(req), config);
        const { id } = getEndpoint(req);
        ensureRefs(item.response);
        store.update(id, item);
        return store.endpoint(id);
    });
    route('patch', '/endpoints/:id', async req => {
        const data = await json(req);
        const item = getEndpoint(req);
        check(typeof data.enabled === 'boolean', 'Provide an enabled boolean');
        store.update(item.id, endpoint({ ...item, enabled: data.enabled }, config));
        return store.endpoint(item.id);
    });
    route('post', '/endpoints/:id/duplicate', req => {
        const original = getEndpoint(req);
        return create(endpoint({ ...original, name: original.name.slice(0, 113) + ' (copy)', enabled: false }, config));
    });
    route('post', '/endpoints/:id/reset', req => {
        store.reset(getEndpoint(req).id);
        return { ok: true };
    });
    route('delete', '/endpoints/:id', req => {
        store.deleteEndpoint(getEndpoint(req).id);
        return { ok: true };
    });
    route('get', '/endpoints/:id/queue', req => store.queued(getEndpoint(req).id));
    route('post', '/endpoints/:id/queue', async req => {
        const item = response(await json(req), config, 2);
        const { id } = getEndpoint(req);
        ensureRefs(item);
        check(store.queued(id).length < 100, 'Endpoint queue is full');
        store.queue(id, item);
        return store.queued(id);
    });
    route('delete', '/endpoints/:id/queue/:item', req => {
        check(store.cancelQueued(getEndpoint(req).id, Number(req.params.item)), 'Queue item no longer exists');
        return { ok: true };
    });
    route('post', '/test', async req => {
        const input = await json(req);
        check(typeof input.path === 'string' && parseTarget(input.path), 'Expected a concrete /api/ path');
        const method = choice(input.method, ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'], 'HTTP method');
        const headers = new Headers(object(input.headers ?? {}, 'Request headers'));
        for (const name of ['host', 'content-length', 'transfer-encoding', 'connection', 'upgrade']) headers.delete(name);
        if (config.apiKey) headers.set('x-api-key', config.apiKey);
        const result = await fetch('http://127.0.0.1:' + config.apiPort + input.path, {
            method, headers, redirect: 'manual', signal: AbortSignal.timeout(130000),
            body: ['GET', 'HEAD'].includes(method) ? undefined : input.body
        }).catch(() => { throw new HttpError(502, 'The test request disconnected or timed out'); });
        await result.body?.cancel();
        const scrub = scrubber();
        return { status: result.status, headers: scrub.value(Object.fromEntries(result.headers)) };
    });
    route('get', '/history', req => {
        const query = {};
        if (req.query.deviceId !== undefined) check(fingerprintPattern.test(req.query.deviceId), 'Invalid history filter deviceId');
        for (const name of ['search', 'method', 'status', 'endpointId', 'deviceId', 'from', 'to', 'before']) {
            if (req.query[name] !== undefined) {
                check(typeof req.query[name] === 'string' && req.query[name].length <= 256, 'Invalid history filter ' + name);
                query[name] = req.query[name];
            }
        }
        return scrubber().value(store.history(query));
    });
    route('get', '/history/:id', req => {
        const item = store.log(req.params.id);
        if (!item) throw new HttpError(404, 'History item not found');
        return cleanEntries([item])[0];
    });
    route('post', '/history/export', async (req, res) => {
        const { ids } = await json(req);
        check(Array.isArray(ids) && ids.length <= 100 && ids.every(id => typeof id === 'string' && uuid.test(id)), 'Select up to 100 history entries');
        res.setHeader('x-playground-export-warning', privacyWarning);
        return cleanEntries(ids.map(id => store.log(id)).filter(Boolean));
    });
    route('delete', '/history', () => { store.clearHistory(); return { ok: true }; });
    route('get', '/pending', () => cleanEntries(dispatcher.pending()));
    route('post', '/pending/:id', async req => {
        const reply = response(await json(req), config, 2);
        ensureRefs(reply);
        return { state: await dispatcher.deliver(req.params.id, reply) };
    });
    route('get', '/files', () => store.files().map(file => ({ ...file, references: store.references(file.id) })));
    route('post', '/files', async req => {
        if (uploading) throw new HttpError(429, 'Another upload is in progress');
        if (req.headers['content-type'] !== 'application/octet-stream') throw new HttpError(415, 'Expected raw binary upload');
        uploading = true;
        try {
            const limit = Math.min(store.config().uploadBytes, config.maxFiles - store.used());
            if (limit < 1) throw new HttpError(507, 'File storage capacity reached');
            return await upload(req, store, limit);
        } finally {
            uploading = false;
        }
    });
    route('put', '/files/:id', async req => {
        const input = await json(req);
        const { id, size, ...existing } = getFile(req);
        store.editFile(id, { ...existing, ...metadata(input, existing.displayName) });
        return store.file(id);
    });
    route('get', '/files/:id/download', async (req, res) => {
        const file = getFile(req);
        const encoded = encodeURIComponent(file.filename).replace(/['()*]/g, character => '%' + character.charCodeAt(0).toString(16));
        res.set('content-type', 'application/octet-stream');
        res.set('content-length', String(file.size));
        res.set('content-disposition', "attachment; filename*=UTF-8''" + encoded);
        await download(res, store.filePath(file.id), file.size);
    });
    route('delete', '/files/:id', async req => {
        const { id } = getFile(req);
        if (dispatcher.sensors.firmware.references(id)) throw new HttpError(409, 'File is retained by a sensor firmware release');
        const refs = store.references(id);
        if (refs.length && req.query.confirm !== 'true') throw new HttpError(409, 'File is referenced by endpoints ' + refs.join(', '));
        store.deleteFile(id);
        await unlink(store.filePath(id)).catch(error => {
            if (!['ENOENT', 'EPERM', 'EBUSY'].includes(error.code)) throw error;
        });
        return { ok: true };
    });
    route('get', '/settings', () => ({
        settings: store.config(), maxima: config.defaults, version,
        build: process.env.PLAYGROUND_BUILD || 'local', apiAuth: config.apiAuth, defaultAuth: config.defaultAuth,
        apiKeyConfigured: Boolean(config.apiKey), tokenSeconds: config.tokenSeconds, deviceTokens: config.deviceTokens,
        authRateLimit: config.authRateLimit,
        requestBytes: config.requestBytes, rateLimit: config.rateLimit, concurrent: config.concurrent,
        maxPending: config.pendingLimit, maxDelay: config.delayLimit, maxStoredBytes: config.maxFiles
    }));
    route('put', '/settings', async req => {
        const value = settings(await json(req), config);
        store.saveSettings(value);
        store.prune(value);
        return value;
    });
    // Device registry. The same operations serve the dashboard and a future authenticated commissioning client.
    const getDevice = req => {
        const id = req.params.id;
        const device = fingerprintPattern.test(id) && store.device(id);
        if (!device) throw new HttpError(404, 'Device not found');
        return device;
    };
    const observedIds = () => new Set(dispatcher.observedDevices().map(item => item.fingerprint));
    const view = device => deviceView(device, observedIds().has(device.fingerprint));
    const detail = device => ({ ...view(device), tokens: store.deviceTokens(device.fingerprint) });
    route('get', '/devices', () => {
        const seen = observedIds();
        return store.devices().map(device => deviceView(device, seen.has(device.fingerprint)));
    });
    route('get', '/devices/observed', () => dispatcher.observedDevices());
    route('post', '/devices', async (req, res) => {
        const input = await json(req);
        check(Object.keys(input).every(name => ['provisioning', 'name', 'approve'].includes(name)), 'Unexpected device property');
        const id = parseProvisioning(input.provisioning);
        check(id, 'Enter APG1 provisioning text or a 64-character lowercase hexadecimal fingerprint');
        const name = deviceName(input.name);
        check(input.approve === undefined || typeof input.approve === 'boolean', 'Approve must be a boolean');
        const existing = store.device(id);
        if (existing) {
            res.statusCode = 409;
            return { error: 'Device is already registered', device: detail(existing) };
        }
        if (store.deviceCount() >= deviceLimit) throw new HttpError(409, 'Device capacity reached');
        store.addDevice(id, name, input.approve !== false);
        dispatcher.forgetObserved(id);
        res.statusCode = 201;
        return detail(store.device(id));
    });
    route('get', '/devices/:id', req => detail(getDevice(req)));
    route('patch', '/devices/:id', async req => {
        const input = await json(req);
        check(Object.keys(input).length === 1 && Object.hasOwn(input, 'name'), 'Provide a name');
        const { fingerprint } = getDevice(req);
        store.renameDevice(fingerprint, deviceName(input.name));
        return detail(store.device(fingerprint));
    });
    route('post', '/devices/:id/approve', req => {
        const { fingerprint } = getDevice(req);
        store.approveDevice(fingerprint);
        return detail(store.device(fingerprint));
    });
    route('post', '/devices/:id/revoke', req => {
        const { fingerprint } = getDevice(req);
        store.revokeDevice(fingerprint);
        return detail(store.device(fingerprint));
    });
    route('delete', '/devices/:id/tokens', req => {
        const { fingerprint } = getDevice(req);
        return { revoked: store.revokeTokens(fingerprint) };
    });
    route('delete', '/devices/:id/tokens/:token', req => {
        const { fingerprint } = getDevice(req);
        check(/^[1-9]\d{0,15}$/.test(req.params.token), 'Invalid token identifier');
        if (!store.revokeToken(fingerprint, Number(req.params.token))) throw new HttpError(404, 'Token not found');
        return { revoked: 1 };
    });
    route('delete', '/devices/:id', req => {
        store.deleteDevice(getDevice(req).fingerprint);
        return { ok: true };
    });

    function restore(items) {
        return store.transaction(() => {
            const existing = new Set(store.endpoints().map(key));
            return items.map(item => endpoint(item, config)).filter(item => !existing.has(key(item))).map(create);
        });
    }
    route('post', '/examples', () => restore(examples));
    route('post', '/examples/distribution', async req => {
        const { fileId } = await json(req);
        check(typeof fileId === 'string' && uuid.test(fileId) && store.file(fileId), 'Select an uploaded file');
        return restore(distribution(fileId));
    });
    route('get', '/config', (req, res) => {
        const scrub = scrubber();
        res.setHeader('x-playground-export-warning', privacyWarning);
        return {
            schemaVersion: 1,
            // Rules kept disabled under the reserved /api/auth/ namespace after an upgrade cannot be imported, so leave them out.
            endpoints: store.endpoints().filter(item => !reservedNamespace(item.path)).map(({ id, hits, sequence, ...item }) => safeRule(item, scrub))
        };
    });
    route('post', '/config/import', async req => {
        const { document, mode = 'merge', duplicates = 'skip', preview = true, allowMissing = false } = await json(req);
        object(document, 'Configuration document');
        check(document.schemaVersion === 1, 'Unsupported configuration schema version');
        check(Object.keys(document).every(name => ['schemaVersion', 'endpoints'].includes(name)), 'Unexpected configuration property');
        check(Array.isArray(document.endpoints) && document.endpoints.length <= endpointLimit, 'Provide an endpoint list of up to ' + endpointLimit);
        choice(mode, ['merge', 'replace'], 'import mode');
        choice(duplicates, ['skip', 'update', 'keep'], 'duplicate policy');
        check(typeof preview === 'boolean' && typeof allowMissing === 'boolean', 'Invalid import flags');
        const rules = document.endpoints.map((item, index) => {
            try { return endpoint(item, config); } catch (error) { throw new HttpError(400, 'Endpoint ' + (index + 1) + ': ' + error.message); }
        });
        const missingFiles = [...new Set(rules.flatMap(item => fileRefs(item.response)))].filter(id => !store.file(id));
        const plan = () => {
            const known = new Map(mode === 'merge' ? store.endpoints().map(item => [key(item), item.id]) : []);
            const actions = [];
            for (const rule of rules) {
                const existing = known.get(key(rule));
                let action = existing === undefined || duplicates === 'keep' ? 'create' : duplicates;
                if (action === 'update' && existing === null) action = 'skip';
                actions.push({ rule, existing, action });
                if (action === 'create') known.set(key(rule), null);
            }
            return actions;
        };
        const actions = plan();
        const result = { missingFiles, actions: actions.map(({ rule, action }) => ({ name: rule.name, method: rule.method, path: rule.path, action })) };
        if (preview) return result;
        if (missingFiles.length && !allowMissing) throw new HttpError(409, 'Import references missing files. Review the preview.');
        store.transaction(() => {
            if (mode === 'replace') store.clearEndpoints();
            for (const { rule, existing, action } of actions) {
                if (fileRefs(rule.response).some(id => missingFiles.includes(id))) rule.enabled = false;
                if (action === 'create') create(rule);
                if (action === 'update') store.update(existing, rule);
            }
        });
        return result;
    });
}

module.exports = { management };
