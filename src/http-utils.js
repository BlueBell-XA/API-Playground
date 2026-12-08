'use strict';

const { createHash, timingSafeEqual } = require('node:crypto');
const { validateHeaderValue } = require('node:http');
const { validPath } = require('./model');

class HttpError extends Error {
    constructor(status, message) {
        super(message);
        this.status = status;
    }
}

const hash = value => createHash('sha256').update(value).digest();
const equal = (left, right) => timingSafeEqual(hash(left), hash(right));

function sendJSON(res, status, data) {
    if (res.destroyed || res.writableEnded) return;
    res.setHeader('cache-control', 'no-store');
    res.setHeader('content-type', 'application/json; charset=utf-8');
    res.statusCode = status;
    res.end(JSON.stringify(data));
}

async function body(req, limit) {
    if (Number(req.headers['content-length']) > limit) {
        throw new HttpError(413, 'Request body exceeds the limit');
    }
    const chunks = [];
    let size = 0;
    for await (const chunk of req.iterator({ destroyOnReturn: false })) {
        size += chunk.length;
        if (size > limit) {
            throw new HttpError(413, 'Request body exceeds the limit');
        }
        chunks.push(chunk);
    }
    return Buffer.concat(chunks, size);
}

function parseJSON(text) {
    try { return JSON.parse(text); } catch { return undefined; }
}

function parseTarget(target) {
    if (!target.startsWith('/api/') || target.length > 8192 || target.includes('#')) return null;
    const divider = target.indexOf('?');
    const raw = divider < 0 ? target : target.slice(0, divider);
    const decoded = [];
    for (const segment of raw.split('/')) {
        try { decoded.push(decodeURIComponent(segment)); } catch { return null; }
    }
    if (decoded.some(segment => segment.includes('/'))) return null;
    const path = decoded.join('/');
    if (!validPath(path)) return null;
    return { path, query: new URLSearchParams(divider < 0 ? '' : target.slice(divider + 1)) };
}

function lookup(source, key) {
    for (const part of key.split('.')) {
        if (!source || ['constructor', 'prototype', '__proto__'].includes(part) || !Object.hasOwn(source, part)) return undefined;
        source = source[part];
    }
    return source;
}

const sensitiveName = /authorization|cookie|api[-_. ]?key|password|passwd|secret|token|credentials|signature/i;
const hidden = '[REDACTED]';

function redactor(extra, secrets) {
    const names = new Set(extra.map(name => name.toLowerCase()));
    const sensitive = name => sensitiveName.test(name) || names.has(name.toLowerCase());
    const spellings = [...new Set(secrets.filter(Boolean).flatMap(secret => [
        secret, JSON.stringify(secret).slice(1, -1), encodeURIComponent(secret),
        Buffer.from(secret).toString('base64'), Buffer.from(secret).toString('base64url')
    ]))].sort((a, b) => b.length - a.length);
    const overlap = spellings[0]?.length ?? 0;
    function text(value) {
        for (const secret of spellings) value = value.replaceAll(secret, hidden);
        return value.replace(/(?<![\w.-])("?([\w.-]+)"?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|[^&\s,;}\]]+)/g,
            (match, prefix, key) => sensitive(key) ? prefix + hidden : match);
    }
    function binary(bytes) {
        let safe = bytes.toString('latin1');
        for (const secret of spellings) safe = safe.replaceAll(secret, '*'.repeat(secret.length));
        return Buffer.from(safe, 'latin1');
    }
    function value(input, depth = 0) {
        if (depth > 24) return '[Depth limit]';
        if (typeof input === 'string') return text(input);
        if (Array.isArray(input)) return input.map(item => value(item, depth + 1));
        if (input && typeof input === 'object') {
            return Object.fromEntries(Object.entries(input).map(([key, item]) => [
                text(key), sensitive(key) ? hidden : value(item, depth + 1)
            ]));
        }
        return input;
    }
    function sensitiveJSONField(raw) {
        for (const token of raw.matchAll(/"(?:\\[\s\S]|[^"\\])*(?:"|\\?$)/g)) {
            const tail = raw.slice(token.index + token[0].length);
            if (tail.trimStart().startsWith(':') && sensitive(parseJSON(token[0]) ?? token[0])) return true;
        }
        return false;
    }
    function preview(bytes, contentType, limit, size = bytes.length) {
        if (!bytes.length || !limit) return { format: 'text', data: '', truncated: size > 0 };
        const truncated = size > limit;
        if (/(?:^text\/|json|xml|x-www-form-urlencoded)/i.test(contentType || '')) {
            const raw = bytes.toString('utf8');
            let data;
            if (/json/i.test(contentType)) {
                const parsed = parseJSON(raw);
                if (parsed !== undefined) data = JSON.stringify(value(parsed));
                else if (!truncated && !names.size && !sensitiveJSONField(raw)) data = text(raw);
                else data = '[Preview omitted: unparseable JSON]';
            } else if (/x-www-form-urlencoded/i.test(contentType)) {
                data = new URLSearchParams([...new URLSearchParams(raw)].map(([key, item]) =>
                    [text(key), sensitive(key) ? hidden : text(item)])).toString();
            } else {
                data = text(raw);
            }
            if (/xml/i.test(contentType)) {
                data = data.replace(/<([\w:.-]+)(?:\s[^>]*)?>([^<]*)<\/\1\s*>/g, (all, key) =>
                    sensitive(key) ? '<' + key + '>' + hidden + '</' + key + '>' : all);
            }
            const encoded = Buffer.from(data);
            let end = Math.min(limit, encoded.length);
            while ((encoded[end] & 0xc0) === 0x80) end--;
            return { format: 'text', data: encoded.toString('utf8', 0, end), truncated: truncated || encoded.length > end };
        }
        return { format: 'hex', data: binary(bytes.subarray(0, limit + overlap)).subarray(0, limit).toString('hex'), truncated };
    }
    return { value, preview, binary, overlap };
}

function deploymentRedactor(settings, config, extra = []) {
    const basic = Buffer.from(config.adminUser + ':' + config.adminPassword).toString('base64');
    return redactor(settings.redacted, [config.apiKey, config.adminPassword, config.credentialSecret, basic, config.dashboardToken, ...extra]);
}

const responseHeaderBytes = 12 * 1024;
const headerBytes = (name, value) => Buffer.byteLength(name) + Buffer.byteLength(String(value)) + 4;

function render(template, context, header, remaining = Infinity) {
    const limit = Math.min(remaining, header ? 4096 : 1024 ** 2);
    const pieces = [];
    let size = 0;
    let highSurrogate = '';
    function append(piece) {
        if (size + piece.length > limit) throw new HttpError(422, 'Response template exceeds the size limit');
        // Count a surrogate pair once even if its halves come from separate substitutions.
        piece = highSurrogate + piece;
        highSurrogate = /[\uD800-\uDBFF]$/.test(piece) ? piece.slice(-1) : '';
        if (highSurrogate) piece = piece.slice(0, -1);
        size += Buffer.byteLength(piece);
        if (size + (highSurrogate ? 3 : 0) > limit) throw new HttpError(422, 'Response template exceeds the size limit');
        if (piece) pieces.push(piece);
    }
    function json(item) {
        if (typeof item === 'string') {
            append('"');
            for (let offset = 0; offset < item.length;) {
                let end = Math.min(offset + 1024, item.length);
                if (item.charCodeAt(end - 1) >= 0xd800 && item.charCodeAt(end - 1) <= 0xdbff &&
                    item.charCodeAt(end) >= 0xdc00 && item.charCodeAt(end) <= 0xdfff) end++;
                append(JSON.stringify(item.slice(offset, end)).slice(1, -1));
                offset = end;
            }
            append('"');
        } else if (Array.isArray(item)) {
            append('[');
            for (let i = 0; i < item.length; i++) {
                if (i) append(',');
                json(item[i] ?? null);
            }
            append(']');
        } else if (item && typeof item === 'object') {
            append('{');
            let first = true;
            for (const key of Object.keys(item)) {
                if (item[key] === undefined) continue;
                if (!first) append(',');
                first = false;
                json(key);
                append(':');
                json(item[key]);
            }
            append('}');
        } else {
            append(JSON.stringify(item));
        }
    }
    let offset = 0;
    for (const match of template.matchAll(/\{\{\s*(json:)?([\w.-]+)\s*\}\}/g)) {
        append(template.slice(offset, match.index));
        offset = match.index + match[0].length;
        const item = lookup(context, match[2]);
        if (match[1] || (item && typeof item === 'object')) json(item ?? null);
        else if (item !== undefined && item !== null) append(String(item));
    }
    append(template.slice(offset));
    pieces.push(highSurrogate);
    const result = pieces.join('');
    if (header) {
        try { validateHeaderValue(header, result); } catch { throw new HttpError(422, 'Invalid rendered response header'); }
    }
    return result;
}

module.exports = { HttpError, body, deploymentRedactor, equal, headerBytes, lookup, parseJSON, parseTarget, render, responseHeaderBytes, sendJSON };
