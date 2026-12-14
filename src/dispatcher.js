'use strict';

const { randomInt, randomUUID } = require('node:crypto');
const { pipeline } = require('node:stream/promises');
const { setTimeout: wait } = require('node:timers/promises');
const { contentTypes, methods } = require('./model');
const { chunk, range, readSlice, withFile } = require('./files');
const { createDeviceAuth, reservedAuthPath, tokenShaped } = require('./devices');
const { createSensorService } = require('./sensors');
const { HttpError, body, deploymentRedactor, equal, headerBytes, lookup, parseJSON, parseTarget, render, responseHeaderBytes, sendJSON } = require('./http-utils');

function routeParams(pattern, path) {
    const expected = pattern.split('/');
    const actual = path.split('/');
    const params = Object.create(null);
    for (const [i, segment] of expected.entries()) {
        if (segment.startsWith('*')) {
            if (i >= actual.length) return null;
            params[segment.slice(1)] = actual.slice(i).join('/');
            return params;
        }
        if (segment.startsWith(':') && actual[i]) params[segment.slice(1)] = actual[i];
        else if (segment !== actual[i]) return null;
    }
    return expected.length === actual.length ? params : null;
}

function matchesHead(rule, request, target) {
    return Object.entries(rule.query).every(([key, value]) => target.query.getAll(key).includes(value)) &&
        Object.entries(rule.headers).every(([key, value]) => request.headers[key.toLowerCase()] === value);
}

function matchesBody(rule, bytes, json) {
    return Object.entries(rule.json).every(([key, value]) => lookup(json, key) === value) &&
        (rule.raw === undefined || bytes.equals(Buffer.from(rule.raw))) &&
        (rule.rawBase64 === undefined || bytes.equals(Buffer.from(rule.rawBase64, 'base64')));
}

function rejectEarly(res, status, error, retryAfter = 1) {
    res.setHeader('connection', 'close');
    if (status === 429) res.setHeader('retry-after', String(retryAfter));
    sendJSON(res, status, { error });
}

// Endpoint authentication modes. "required" is the static deployment API key, kept under its 1.0 name.
function permitted(mode, credentials) {
    if (mode === 'none') return true;
    if (mode === 'required') return credentials.key;
    if (mode === 'device') return Boolean(credentials.device);
    if (mode === 'key-or-device') return credentials.key || Boolean(credentials.device);
    return false;
}

function includesFault(fault, count) {
    if (!fault.enabled) return false;
    if ((fault.every || fault.numbers.length) && !(fault.numbers.includes(count) || (fault.every && count % fault.every === 0))) return false;
    return randomInt(100) < fault.chance;
}

function createDispatcher(store, config) {
    const pending = new Map();
    const active = new Set();
    const defaultResponse = { mode: 'empty', headers: {}, delayMs: 0 };
    const normal = { count: 0, active: 0, limit: config.rateLimit };
    const anonymous = { count: 0, active: 0, limit: config.anonymousRateLimit };
    const authentication = { count: 0, active: 0, limit: config.authRateLimit };
    const anonymousConcurrent = Math.max(1, Math.min(8, Math.floor(config.concurrent / 4)));
    const auth = createDeviceAuth(store, config);
    const sensors = createSensorService(store, config);
    let anonymousPending = 0;
    let windowStarted = performance.now();
    let lastPrune = 0;
    let stopping = false;

    function* candidates(req, target) {
        for (const rule of store.rules(req.method)) {
            const params = routeParams(rule.path, target.path);
            if (params && matchesHead(rule.match, req, target)) yield { rule, params };
        }
    }

    const authMode = rule => (!rule || rule.auth === 'inherit' ? config.defaultAuth : rule.auth);
    const unmatchedAllowed = credentials => credentials.key || Boolean(credentials.device) || config.defaultAuth === 'none';

    // Decide from headers alone whether the credentials could reach any candidate, before reading a body.
    function mayMatch(req, target, credentials) {
        for (const { rule } of candidates(req, target)) {
            if (permitted(authMode(rule), credentials)) return true;
            const match = rule.match;
            if (match.raw === undefined && match.rawBase64 === undefined && !Object.keys(match.json).length) return false;
        }
        return unmatchedAllowed(credentials);
    }

    function resetWindow(now) {
        if (now - windowStarted < 60000) return;
        windowStarted = now;
        normal.count = anonymous.count = authentication.count = 0;
        auth.resetWindow();
    }
    const windowRemaining = () => Math.max(1, Math.ceil((windowStarted + 60000 - performance.now()) / 1000));

    async function authenticate(req, res, target) {
        const lane = authentication;
        if (stopping) return rejectEarly(res, 503, 'API is stopping');
        if (lane.count >= lane.limit || active.size >= config.concurrent || lane.active >= anonymousConcurrent) {
            res.setHeader('connection', 'close');
            const retry = lane.count >= lane.limit ? windowRemaining() : 1;
            res.setHeader('retry-after', String(retry));
            return sendJSON(res, 429, { status: 'rate_limited', retry_after_seconds: retry });
        }
        lane.count++;
        const controller = new AbortController();
        active.add(controller);
        lane.active++;
        try {
            await auth.handle(req, res, target, windowRemaining);
        } finally {
            active.delete(controller);
            lane.active--;
        }
    }

    function record(entry, settings, completed = false) {
        try {
            if (settings.logBodyBytes && !store.config().logBodyBytes) {
                delete entry.requestBody;
                delete entry.responseBody;
            }
            store.record(entry);
            if (completed) store.count(entry.status);
            if (Date.now() - lastPrune > 1000) {
                store.prune(settings);
                lastPrune = Date.now();
            }
        } catch {
            console.error('Could not persist request history');
        }
    }

    function manuallyRespond(entry, reply, signal, isAnonymous) {
        if (pending.size >= config.pendingLimit ||
            (isAnonymous && anonymousPending >= Math.max(1, Math.floor(config.pendingLimit / 4)))) {
            throw new HttpError(503, 'Pending response limit reached');
        }
        if (isAnonymous) anonymousPending++;
        return new Promise(resolve => {
            const expiresAt = new Date(Date.now() + reply.timeoutMs).toISOString();
            const disconnected = () => finish(null, 'disconnected');
            function finish(value, outcome) {
                clearTimeout(timer);
                signal.removeEventListener('abort', disconnected);
                pending.delete(entry.id);
                if (isAnonymous) anonymousPending--;
                entry.manual = outcome;
                resolve(value);
            }
            const timer = setTimeout(() => finish(reply.fallback, 'timed-out'), reply.timeoutMs);
            pending.set(entry.id, {
                entry, expiresAt,
                active: () => !signal.aborted,
                deliver: value => new Promise(resolveDelivery => {
                    entry.resolveDelivery = resolveDelivery;
                    finish(value, 'submitted');
                })
            });
            signal.addEventListener('abort', disconnected, { once: true });
            if (signal.aborted) disconnected();
        });
    }

    async function dispatch(req, res) {
        if (req.method === 'GET' && req.url === '/_playground/ready') {
            let ready = false;
            try { ready = !stopping && store.ready(); } catch { /* SQLite is unavailable. */ }
            res.writeHead(ready ? 204 : 503, { 'cache-control': 'no-store' }).end();
            return;
        }
        if (!req.url.startsWith('/api/')) {
            res.writeHead(404, { 'cache-control': 'no-store' }).end();
            return;
        }
        const started = performance.now();
        resetWindow(started);
        const target = parseTarget(req.url);
        // The reserved device authentication namespace never reaches configurable endpoint rules.
        if (target && reservedAuthPath(target.path)) return authenticate(req, res, target);
        const bearer = /^Bearer ([^\s]+)$/i.exec(req.headers.authorization || '')?.[1];
        const supplied = req.headers['x-api-key'] || bearer || '';
        let device = null;
        if (bearer && tokenShaped(bearer) && !(config.apiKey && equal(bearer, config.apiKey))) {
            try { device = auth.resolveToken(bearer); } catch { console.error('Device token lookup failed'); }
        }
        const credentials = { key: Boolean(config.apiKey && supplied && equal(supplied, config.apiKey)), device };
        const authenticated = credentials.key || Boolean(device);
        const isAnonymous = !authenticated && Boolean(config.apiKey || config.defaultAuth !== 'none' || bearer);
        const lane = isAnonymous ? anonymous : normal;
        if (stopping) return rejectEarly(res, 503, 'API is stopping');
        if (lane.count >= lane.limit || active.size >= config.concurrent ||
            (isAnonymous && lane.active >= anonymousConcurrent)) {
            return rejectEarly(res, 429, 'Request allowance exceeded', lane.count >= lane.limit ? windowRemaining() : 1);
        }
        lane.count++;
        if (!target) return rejectEarly(res, 400, 'Invalid API path');
        if (!methods.includes(req.method)) {
            res.setHeader('allow', methods.join(', '));
            return rejectEarly(res, 405, 'Unsupported method');
        }
        if (sensors.handles(target.path)) {
            // Reserved sensor exchanges contain credentials and authenticators.
            // Apply normal admission limits, but never create a history entry.
            const controller = new AbortController();
            active.add(controller); lane.active++;
            res.once('close', () => { if (!res.writableFinished) controller.abort(); });
            try { await sensors.handle(req, res, target, credentials); }
            finally {
                active.delete(controller); lane.active--;
                if (device) { try { store.touchDevice(device.id); } catch { /* No secret diagnostics. */ } }
            }
            return;
        }
        if (!mayMatch(req, target, credentials)) return rejectEarly(res, 401, 'Invalid API credentials');
        if (Number(req.headers['content-length']) > config.requestBytes) return rejectEarly(res, 413, 'Request body exceeds the limit');
        const settings = store.config();
        // Mask the presented bearer token in every logged representation of this exchange.
        const scrub = deploymentRedactor(settings, config, bearer && tokenShaped(bearer) ? [bearer] : []);
        const queryPairs = [...(target?.query ?? [])].flatMap(([name, value]) => Object.entries(scrub.value({ [name]: value })));
        const entry = {
            id: randomUUID(), time: new Date().toISOString(), method: req.method,
            path: scrub.value(target?.path ?? req.url.split('?')[0]),
            query: scrub.value(Object.fromEntries(target?.query ?? [])),
            queryPairs,
            requestHeaders: scrub.value(req.headers), requestType: scrub.value(req.headers['content-type'] || ''),
            requestBytes: 0, responseBytes: 0, state: 'receiving'
        };
        if (device) entry.device = { id: device.id, name: device.name };
        const controller = new AbortController();
        const { signal } = controller;
        active.add(controller);
        lane.active++;
        res.once('close', () => { if (!res.writableFinished) controller.abort(); });
        const logPreview = (bytes, type, size) => scrub.preview(bytes, type, settings.logBodyBytes, size);
        const delay = async ms => { if (ms) await wait(ms, undefined, { signal }); };

        async function filePreview(handle, start, length, size, corrupt) {
            if (!settings.logBodyBytes || !length || req.method === 'HEAD') return Buffer.alloc(0);
            const first = Math.max(0, start - scrub.overlap);
            const count = Math.min(length, settings.logBodyBytes);
            const last = Math.min(size, start + count + scrub.overlap);
            // Redact before cutting the diagnostic range, including secrets that straddle a chunk boundary.
            const preview = scrub.binary(await readSlice(handle, first, last - first)).subarray(start - first, start - first + count);
            if (corrupt) preview[0] ^= 1;
            return preview;
        }

        function startResponse(status, headers, size, preview, binary = false, previewSize = size) {
            const hasBody = ![204, 205, 304].includes(status);
            const actual = hasBody ? size : 0;
            const output = { ...headers, 'cache-control': 'no-store' };
            if (hasBody || status === 205) output['content-length'] = actual;
            const total = Object.entries(output).reduce((sum, [name, value]) => sum + headerBytes(name, value), 0);
            if (total > responseHeaderBytes) throw new HttpError(422, 'Response headers exceed the size limit');
            if (req.method === 'HEAD') entry.responseBytes = 0;
            else entry.responseBytes = actual;
            entry.status = status;
            entry.responseHeaders = scrub.value(output);
            if (settings.logBodyBytes) entry.responseBody = logPreview(entry.responseBytes ? preview : Buffer.alloc(0),
                binary ? 'application/octet-stream' : output['content-type'], entry.responseBytes ? previewSize : 0);
            res.writeHead(status, output);
            return hasBody && req.method !== 'HEAD';
        }

        function send(status, headers, bytes, binaryPreview, previewSize) {
            res.end(startResponse(status, headers, bytes.length, binaryPreview ?? bytes,
                binaryPreview !== undefined, previewSize) ? bytes : undefined);
        }

        try {
            if (req.headers.expect?.toLowerCase() === '100-continue') res.writeContinue();
            const bytes = await body(req, config.requestBytes);
            entry.requestBytes = bytes.length;
            const type = req.headers['content-type'] || 'application/octet-stream';
            const json = /json/i.test(type) ? parseJSON(bytes.toString()) : undefined;
            if (settings.logBodyBytes) entry.requestBody = logPreview(bytes, type);
            let selected;
            for (const candidate of candidates(req, target)) {
                if (!matchesBody(candidate.rule.match, bytes, json)) continue;
                selected = candidate;
                break;
            }
            if (selected ? !permitted(authMode(selected.rule), credentials) : !unmatchedAllowed(credentials)) {
                throw new HttpError(401, 'Invalid API credentials');
            }
            if (!selected) throw new HttpError(404, 'No matching endpoint');
            const { rule, params } = selected;
            entry.endpointId = rule.id;
            entry.endpoint = scrub.value(rule.name);
            entry.rule = rule.id;
            const { hits, sequence, queued } = store.hit(rule.id);
            let reply = queued || rule.response;
            let fault = includesFault(rule.fault, hits) ? rule.fault : null;
            if (fault) entry.fault = fault.action === 'none' ? 'random-delay' : fault.action;
            await delay(Math.min(config.delayLimit, reply.delayMs + (fault ? randomInt(fault.minDelayMs, fault.maxDelayMs + 1) : 0)));
            if (fault?.action === 'no-response') await delay(fault.timeoutMs);
            if (fault?.action === 'no-response' || fault?.action === 'disconnect') {
                entry.state = 'terminated';
                res.destroy();
                return;
            }
            if (reply.mode === 'manual' && fault?.action !== 'error') {
                entry.state = 'pending';
                record(entry, settings);
                reply = await manuallyRespond(entry, reply, signal, isAnonymous);
                if (!reply) return;
                await delay(reply.delayMs);
            }
            if (reply.mode === 'sequence' || reply.mode === 'random') {
                const index = reply.mode === 'sequence' ? Math.floor(sequence / reply.repeat) % reply.steps.length : randomInt(reply.steps.length);
                entry.step = index + 1;
                reply = reply.steps[index];
                await delay(reply.delayMs);
            }
            if (fault?.action === 'error') reply = { ...defaultResponse, mode: 'text', body: fault.body, status: fault.status, contentType: fault.contentType };
            signal.throwIfAborted();
            const file = reply.fileId && store.file(reply.fileId);
            if (reply.fileId && !file) throw new HttpError(404, 'Selected file is unavailable');
            const safeRequest = scrub.value({ method: req.method, path: target.path, params, query: Object.fromEntries(target.query), headers: req.headers, body: json });
            const context = {
                request: safeRequest, params: safeRequest.params, query: safeRequest.query,
                headers: safeRequest.headers, body: safeRequest.body, now: new Date().toISOString(),
                id: entry.id, counter: hits, vars: scrub.value(settings.variables),
                device: device ? scrub.value({ id: device.id, name: device.name }) : null,
                file: file && scrub.value({ ...file, chunkSize: reply.chunkSize, chunkCount: Math.ceil(file.size / reply.chunkSize) })
            };
            const headers = Object.create(null);
            let remaining = responseHeaderBytes;
            const templates = { ...reply.headers };
            const typeHeader = fault?.action === 'content-type' ? fault.contentType : reply.contentType || templates['content-type'] ||
                (reply.mode === 'chunk' && reply.encoding === 'json' ? 'application/json' : contentTypes[reply.mode]);
            if (typeHeader) templates['content-type'] = typeHeader;
            for (const [name, value] of Object.entries(templates)) {
                headers[name] = render(value, context, name, remaining - headerBytes(name, ''));
                remaining -= headerBytes(name, headers[name]);
            }
            let status = reply.status;
            let output = Buffer.alloc(0);
            if (fault?.action === 'malformed') output = Buffer.from(fault.body || '{"incomplete":');
            else if (fault?.action !== 'empty' && file && ['file', 'chunk'].includes(reply.mode)) {
                await withFile(store.filePath(file.id), async handle => {
                    let start = 0;
                    let length = file.size;
                    if (reply.mode === 'file') {
                        headers['accept-ranges'] = 'bytes';
                        if (req.headers.range && reply.status === 200 && ['GET', 'HEAD'].includes(req.method)) {
                            const bounds = range(req.headers.range, file.size);
                            if (!bounds) {
                                headers['content-range'] = 'bytes */' + file.size;
                                send(416, headers, output);
                                return;
                            }
                            const [first, last] = bounds;
                            start = first;
                            length = last - first + 1;
                            status = 206;
                        }
                    }
                    let selection;
                    if (reply.mode === 'chunk') {
                        selection = chunk(reply, target.query, params, file, settings.chunkBytes);
                        ({ start, length } = selection);
                    }
                    if (fault?.action === 'truncate') length = Math.min(length, fault.bytes);
                    if (status === 206) {
                        if (!length) { send(200, headers, output); return; }
                        headers['content-range'] = 'bytes ' + start + '-' + (start + length - 1) + '/' + file.size;
                    }
                    if (selection) {
                        const raw = await readSlice(handle, start, length);
                        const corrupt = fault?.action === 'corrupt' && raw.length > 0;
                        const preview = await filePreview(handle, start, length, file.size, corrupt);
                        if (corrupt) raw[0] ^= 1;
                        let segment = raw;
                        if (reply.encoding === 'base64') segment = Buffer.from(segment.toString('base64'));
                        if (reply.encoding === 'json') segment = Buffer.from(JSON.stringify({ offset: start, length, index: selection.index, data: segment.toString('base64') }));
                        send(status, headers, segment, preview, length);
                        return;
                    }
                    const corrupt = fault?.action === 'corrupt' && length > 0;
                    const preview = await filePreview(handle, start, length, file.size, corrupt);
                    const firstByte = corrupt && req.method !== 'HEAD' ? await readSlice(handle, start, 1) : null;
                    if (!startResponse(status, headers, length, preview, true) || !length) { res.end(); return; }
                    let streamStart = start;
                    if (firstByte) { firstByte[0] ^= 1; res.write(firstByte); streamStart++; }
                    if (streamStart < start + length) {
                        await pipeline(handle.createReadStream({ start: streamStart, end: start + length - 1, autoClose: false }), res, { signal });
                    } else res.end();
                });
                entry.state = 'responding';
                return;
            } else if (reply.mode === 'binary' && fault?.action !== 'empty') output = Buffer.from(reply.body, 'base64');
            else if (reply.mode !== 'empty' && fault?.action !== 'empty') output = Buffer.from(render(reply.body, context));
            let binaryPreview;
            if (reply.mode === 'binary') {
                binaryPreview = settings.logBodyBytes && req.method !== 'HEAD'
                    ? scrub.binary(output.subarray(0, settings.logBodyBytes + scrub.overlap))
                    : Buffer.alloc(0);
            }
            if (fault?.action === 'truncate') output = output.subarray(0, fault.bytes);
            if (fault?.action === 'corrupt' && output.length) {
                output[0] ^= 1;
                if (binaryPreview?.length) binaryPreview[0] ^= 1;
            }
            send(status, headers, output, binaryPreview?.subarray(0, output.length));
            entry.state = 'responding';
        } catch (error) {
            if (!signal.aborted && !res.destroyed && !res.headersSent) {
                const status = error instanceof HttpError ? error.status : 500;
                if (status === 413 || !req.complete) res.setHeader('connection', 'close');
                if (status === 500) console.error('API request failed');
                send(status, { 'content-type': 'application/json' }, Buffer.from(JSON.stringify({ error: status === 500 ? 'Internal error' : error.message })));
                entry.state = 'responding';
            } else if (!res.destroyed) res.destroy();
        } finally {
            if (!res.writableFinished && !res.destroyed) {
                await new Promise(resolve => {
                    res.once('finish', resolve);
                    res.once('close', resolve);
                });
            }
            active.delete(controller);
            lane.active--;
            if (entry.state !== 'terminated') entry.state = res.writableFinished ? 'completed' : 'disconnected';
            if (entry.manual === 'submitted') entry.manual = res.writableFinished ? 'delivered' : 'disconnected';
            const resolveDelivery = entry.resolveDelivery;
            delete entry.resolveDelivery;
            entry.latencyMs = Math.round(performance.now() - started);
            record(entry, settings, true);
            if (device) {
                try { store.touchDevice(device.id); } catch { console.error('Could not update device activity'); }
            }
            resolveDelivery?.(entry.manual);
        }
    }

    return {
        dispatch,
        sensors,
        observedDevices: () => auth.observed(),
        forgetObserved: fingerprint => auth.forget(fingerprint),
        pending: () => [...pending.values()].map(({ entry, expiresAt }) => ({ ...entry, expiresAt })),
        deliver(id, reply) {
            const item = pending.get(id);
            if (!item?.active()) throw new HttpError(409, 'The client is no longer waiting');
            return item.deliver(reply);
        },
        stop: () => { stopping = true; for (const controller of active) controller.abort(); sensors.close(); }
    };
}

module.exports = { createDispatcher };
