'use strict';

const { createHash, randomUUID } = require('node:crypto');
const { createWriteStream, createReadStream } = require('node:fs');
const { open, rename, unlink } = require('node:fs/promises');
const { once } = require('node:events');
const { finished, pipeline } = require('node:stream/promises');
const { crc32 } = require('node:zlib');
const { HttpError } = require('./http-utils');
const { string } = require('./model');

function metadata(input, fallback) {
    const displayName = string(input.displayName ?? fallback, 'Display name', 200).trim();
    if (!displayName) throw new HttpError(400, 'Display name is required');
    return {
        displayName,
        version: string(input.version ?? '', 'Version', 120),
        description: string(input.description ?? '', 'Description', 2048)
    };
}

async function upload(req, store, limit) {
    const name = decodeURIComponent(req.headers['x-file-name'] || 'upload.bin');
    if (name.length > 200 || !name.trim() || /[/\\\x00-\x1f\x7f]/.test(name) || ['.', '..'].includes(name)) {
        throw new HttpError(400, 'Invalid upload filename');
    }
    if (Number(req.headers['content-length']) > limit) {
        req.resume();
        throw new HttpError(413, 'Upload exceeds the configured limit');
    }
    const id = randomUUID();
    const path = store.filePath(id);
    const temp = path + '.part';
    const digest = createHash('sha256');
    let crc = 0;
    let size = 0;
    const output = createWriteStream(temp, { flags: 'wx', mode: 0o600 });
    const completed = finished(output);
    completed.catch(() => {});
    try {
        await once(output, 'open');
        for await (const chunk of req.iterator({ destroyOnReturn: false })) {
            size += chunk.length;
            if (size > limit) {
                req.resume();
                throw new HttpError(413, 'Upload exceeds the configured limit');
            }
            digest.update(chunk);
            crc = crc32(chunk, crc);
            if (!output.write(chunk)) await once(output, 'drain');
        }
        output.end();
        await completed;
        await rename(temp, path);
        const value = {
            ...metadata({}, name), filename: name, uploadedAt: new Date().toISOString(),
            sha256: digest.digest('hex'), crc32: crc.toString(16).padStart(8, '0')
        };
        try {
            store.addFile(id, size, value);
        } catch (error) {
            await unlink(path);
            throw error;
        }
        return { id, size, ...value };
    } catch (error) {
        output.destroy();
        await completed.catch(() => {});
        await unlink(temp).catch(() => {});
        throw error;
    }
}

function range(value, size) {
    const match = /^bytes=(\d*)-(\d*)$/i.exec(value);
    if (!match || !size || (!match[1] && !match[2])) return null;
    const left = match[1] ? Number(match[1]) : undefined;
    const right = match[2] ? Number(match[2]) : undefined;
    if ((left !== undefined && !Number.isSafeInteger(left)) || (right !== undefined && !Number.isSafeInteger(right))) return null;
    if (left === undefined) return right > 0 ? [Math.max(0, size - right), size - 1] : null;
    if (left >= size || (right !== undefined && right < left)) return null;
    return [left, Math.min(size - 1, right ?? size - 1)];
}

function chunk(reply, query, params, file, maximum) {
    function parameter(name) {
        const values = query.getAll(name);
        const raw = values.length === 1 ? values[0] : values.length === 0 ? params[name] : '';
        const value = typeof raw === 'string' && /^\d+$/.test(raw) ? Number(raw) : NaN;
        if (!Number.isSafeInteger(value)) throw new HttpError(400, 'Invalid ' + name);
        return value;
    }
    const indexed = reply.chunkMode === 'index';
    const length = indexed ? reply.chunkSize : parameter(reply.lengthParam);
    if (length < 1 || length > maximum) throw new HttpError(400, 'Chunk length exceeds allowed bounds');
    const index = indexed ? parameter(reply.indexParam) : undefined;
    const start = indexed ? index * length : parameter(reply.offsetParam);
    if (!Number.isSafeInteger(start) || start >= file.size) throw new HttpError(416, 'Chunk offset outside the file');
    return { start, length: Math.min(length, file.size - start), index };
}

async function readSlice(handle, start, size) {
    const bytes = Buffer.alloc(size);
    let offset = 0;
    while (offset < size) {
        const { bytesRead } = await handle.read(bytes, offset, size - offset, start + offset);
        if (!bytesRead) throw new Error('Stored file ended unexpectedly');
        offset += bytesRead;
    }
    return bytes;
}

async function download(res, path, length, start = 0) {
    if (!length || res.req.method === 'HEAD') return res.end();
    await pipeline(createReadStream(path, { start, end: start + length - 1 }), res);
}

async function withFile(path, use) {
    let handle;
    try { handle = await open(path, 'r'); } catch { throw new HttpError(404, 'Uploaded file is unavailable'); }
    try { return await use(handle); } finally { await handle.close(); }
}

module.exports = { chunk, download, metadata, range, readSlice, upload, withFile };
