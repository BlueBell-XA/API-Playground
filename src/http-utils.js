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
        req.resume();
        throw new HttpError(413, 'Request body exceeds the limit');
    }
    const chunks = [];
    let size = 0;
    for await (const chunk of req.iterator({ destroyOnReturn: false })) {
        size += chunk.length;
        if (size > limit) {
            req.resume();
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
    function text(value) {
        for (const secret of secrets) if (secret) value = value.replaceAll(secret, hidden);
        return value.replace(/((?:"?[\w.-]*(?:password|passwd|secret|token|api[-_]?key|authorization|signature)[\w.-]*"?)[\s]*[:=][\s]*)(?:"(?:\\.|[^"\\])*"|[^&\s,;}\]]+)/gi, '$1' + hidden);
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
    function preview(bytes, contentType, limit, size = bytes.length) {
        if (!bytes.length || !limit) return { format: 'text', data: '', truncated: size > 0 };
        const truncated = size > limit;
        if (/(?:^text\/|json|xml|x-www-form-urlencoded)/i.test(contentType || '')) {
            const raw = bytes.toString('utf8');
            let data = text(raw);
            if (/json/i.test(contentType)) {
                const parsed = parseJSON(raw);
                if (parsed !== undefined) data = JSON.stringify(value(parsed));
                else if (truncated || names.size) data = '[Preview omitted: unparseable JSON]';
            } else if (/x-www-form-urlencoded/i.test(contentType)) {
                data = new URLSearchParams(value(Object.fromEntries(new URLSearchParams(raw)))).toString();
            } else if (/xml/i.test(contentType)) {
                data = data.replace(/<([\w:.-]+)(?:\s[^>]*)?>([^<]*)<\/\1\s*>/g, (all, key) =>
                    sensitive(key) ? '<' + key + '>' + hidden + '</' + key + '>' : all);
            }
            return { format: 'text', data: Buffer.from(data).subarray(0, limit).toString('utf8'), truncated: truncated || Buffer.byteLength(data) > limit };
        }
        const safe = text(bytes.toString('latin1'));
        return { format: 'hex', data: Buffer.from(safe, 'latin1').subarray(0, limit).toString('hex'), truncated };
    }
    return { value, preview };
}

function render(template, context, header) {
    const result = template.replace(/\{\{\s*(json:)?([\w.-]+)\s*\}\}/g, (_, json, key) => {
        const item = lookup(context, key);
        if (json) return JSON.stringify(item ?? null);
        return item === undefined || item === null ? '' : typeof item === 'object' ? JSON.stringify(item) : String(item);
    });
    if (Buffer.byteLength(result) > 1024 ** 2) throw new HttpError(422, 'Response template exceeds the size limit');
    if (header) {
        try { validateHeaderValue(header, result); } catch { throw new HttpError(422, 'Invalid rendered response header'); }
    }
    return result;
}

module.exports = { HttpError, body, equal, lookup, parseJSON, parseTarget, redactor, render, sendJSON };
