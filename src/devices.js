'use strict';

const { createHash, createPublicKey, randomBytes, verify } = require('node:crypto');
const { HttpError, body, parseJSON, sendJSON } = require('./http-utils');

// Device authentication protocol version 1. docs/device-authentication.md is the normative description.
const protocolVersion = 1;
const signatureContext = 'API-PLAYGROUND-AUTH-V1';
const challengeSeconds = 60;
const pollSeconds = 3;
const authBodyBytes = 2048;
const challengesPerDevice = 4;
const challengeCeiling = 1024;
const deviceRequestsPerMinute = 60;
const observedLimit = 64;
const observedSeconds = 600;
const fingerprintPattern = /^[0-9a-f]{64}$/;
const provisioningPattern = /^APG1:([0-9a-f]{64})$/;
const tokenPattern = /^[A-Za-z0-9_-]{43}$/;
// DER SubjectPublicKeyInfo header for an uncompressed NIST P-256 point (id-ecPublicKey, prime256v1).
const p256Prefix = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');
const metadataFields = ['hardware_id', 'mac_address', 'imei', 'serial_number', 'manufacturer', 'model', 'firmware_version'];
const challengeFields = new Set(['protocol_version', 'device_id', 'public_key', ...metadataFields]);
const verifyFields = new Set(['protocol_version', 'device_id', 'challenge_id', 'signature']);

const sha256 = value => createHash('sha256').update(value).digest('hex');

// Decode unpadded base64url strictly: the text must be the canonical encoding of the bytes.
function base64url(text, maxBytes) {
    if (typeof text !== 'string' || !text || text.length > Math.ceil(maxBytes * 4 / 3) || !/^[A-Za-z0-9_-]+$/.test(text)) return null;
    const bytes = Buffer.from(text, 'base64url');
    return bytes.toString('base64url') === text ? bytes : null;
}

// Returns the canonical DER SPKI bytes of a P-256 public key, or null for any other key or encoding.
function canonicalPublicKey(encoded) {
    const der = base64url(encoded, 512);
    if (!der) return null;
    let key;
    try { key = createPublicKey({ key: der, format: 'der', type: 'spki' }); } catch { return null; }
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') return null;
    const canonical = key.export({ format: 'der', type: 'spki' });
    // Reject compressed points, explicit curve parameters and trailing or alternative encodings.
    if (canonical.length !== 91 || !canonical.subarray(0, p256Prefix.length).equals(p256Prefix) || !canonical.equals(der)) return null;
    return canonical;
}

const fingerprint = der => sha256(der);
const signedMessage = (deviceId, challengeId, nonce) => Buffer.from([signatureContext, deviceId, challengeId, nonce].join('\n'), 'utf8');

function verifySignature(der, deviceId, challengeId, nonce, signature) {
    const bytes = base64url(signature, 72);
    if (!bytes || bytes.length < 8) return false;
    try {
        const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
        return verify('sha256', signedMessage(deviceId, challengeId, nonce), { key, dsaEncoding: 'der' }, bytes);
    } catch {
        return false;
    }
}

function parseProvisioning(input) {
    if (typeof input !== 'string' || input.length > 256) return null;
    const value = input.trim();
    return provisioningPattern.exec(value)?.[1] ?? (fingerprintPattern.test(value) ? value : null);
}

const hashToken = token => sha256(token);
const tokenShaped = value => typeof value === 'string' && tokenPattern.test(value);

function metadataFrom(input) {
    const metadata = {};
    for (const name of metadataFields) {
        const value = input[name];
        if (value === undefined || value === null || value === '') continue;
        if (typeof value !== 'string' || value.length > 128 || /[\x00-\x1f\x7f]/.test(value)) return null;
        metadata[name] = value;
    }
    return metadata;
}

class AuthReply extends Error {
    constructor(status, payload, headers = {}) {
        super(payload.error || payload.status);
        this.status = status;
        this.payload = payload;
        this.headers = headers;
    }
}

const invalid = (error = 'invalid_request') => new AuthReply(400, { status: 'error', error });
const unauthorised = () => new AuthReply(401, { status: 'error', error: 'authentication_failed' });

function createDeviceAuth(store, config) {
    const observed = new Map();
    const perDevice = new Map();

    function observe(fingerprint, metadata, now) {
        for (const [key, item] of observed) if (now - item.lastSeen > observedSeconds * 1000) observed.delete(key);
        const existing = observed.get(fingerprint);
        if (!existing && observed.size >= observedLimit) {
            const oldest = [...observed.values()].reduce((a, b) => (a.lastSeen <= b.lastSeen ? a : b));
            observed.delete(oldest.fingerprint);
        }
        observed.set(fingerprint, {
            fingerprint, metadata, firstSeen: existing?.firstSeen ?? now, lastSeen: now, requests: (existing?.requests ?? 0) + 1
        });
    }

    function limitDevice(fingerprint, retryAfter) {
        const count = (perDevice.get(fingerprint) ?? 0) + 1;
        perDevice.set(fingerprint, count);
        if (count > deviceRequestsPerMinute) {
            throw new AuthReply(429, { status: 'rate_limited', retry_after_seconds: retryAfter() }, { 'retry-after': String(retryAfter()) });
        }
    }

    function fields(input, allowed) {
        if (!input || typeof input !== 'object' || Array.isArray(input)) throw invalid();
        if (Object.keys(input).some(name => !allowed.has(name))) throw invalid();
        if (!Number.isInteger(input.protocol_version)) throw invalid();
        if (input.protocol_version !== protocolVersion) throw invalid('unsupported_protocol_version');
        if (typeof input.device_id !== 'string' || !fingerprintPattern.test(input.device_id)) throw invalid();
        return input;
    }

    function challenge(input, retryAfter) {
        fields(input, challengeFields);
        const metadata = metadataFrom(input);
        if (!metadata || typeof input.public_key !== 'string') throw invalid();
        const der = canonicalPublicKey(input.public_key);
        if (!der) throw invalid('invalid_public_key');
        const id = fingerprint(der);
        if (id !== input.device_id) throw invalid('fingerprint_mismatch');
        limitDevice(id, retryAfter);
        const now = Date.now();
        const device = store.device(id, now);
        const pending = new AuthReply(202, { status: 'pending_approval', retry_after_seconds: pollSeconds }, { 'retry-after': String(pollSeconds) });
        if (!device) {
            observe(id, metadata, now);
            throw pending;
        }
        if (device.publicKey && !device.publicKey.equals(der)) throw invalid('fingerprint_mismatch');
        const contact = Date.parse(device.lastContactAt || 0);
        if (!device.publicKey || JSON.stringify(device.metadata) !== JSON.stringify(metadata) || now - contact >= 15000) {
            store.deviceContact(id, der, metadata, now);
        }
        if (device.status === 'revoked') throw new AuthReply(403, { status: 'revoked' });
        if (device.status !== 'approved') throw pending;
        const issued = {
            id: randomBytes(16).toString('base64url'), fingerprint: id, nonce: randomBytes(32).toString('base64url'),
            now, expiresAt: now + challengeSeconds * 1000, perDevice: challengesPerDevice, ceiling: challengeCeiling
        };
        if (!store.issueChallenge(issued)) {
            throw new AuthReply(503, { status: 'unavailable', retry_after_seconds: 5 }, { 'retry-after': '5' });
        }
        return { status: 'challenge', challenge_id: issued.id, nonce: issued.nonce, expires_in: challengeSeconds };
    }

    function verifyChallenge(input) {
        fields(input, verifyFields);
        if (typeof input.challenge_id !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(input.challenge_id) ||
            typeof input.signature !== 'string' || !/^[A-Za-z0-9_-]{1,96}$/.test(input.signature)) throw invalid();
        // No per-device allowance here: the fingerprint is public, and only a holder of a live challenge gets further.
        const now = Date.now();
        // Consume first, so a challenge is single-use regardless of the verification outcome.
        const nonce = store.consumeChallenge(input.challenge_id, input.device_id, now);
        if (!nonce) throw unauthorised();
        const device = store.device(input.device_id, now);
        if (device?.status === 'revoked') throw new AuthReply(403, { status: 'revoked' });
        if (device?.status !== 'approved' || !device.publicKey) throw unauthorised();
        if (!verifySignature(device.publicKey, input.device_id, input.challenge_id, nonce, input.signature)) throw unauthorised();
        const token = randomBytes(32).toString('base64url');
        const issued = store.issueToken({
            fingerprint: input.device_id, hash: hashToken(token), now,
            expiresAt: now + config.tokenSeconds * 1000, limit: config.deviceTokens
        });
        if (!issued) throw unauthorised();
        return { status: 'authenticated', access_token: token, token_type: 'Bearer', expires_in: config.tokenSeconds };
    }

    const routes = { '/api/auth/challenge': challenge, '/api/auth/verify': verifyChallenge };

    // Handles every request in the reserved /api/auth/ namespace. Nothing here is written to request history.
    async function handle(req, res, target, retryAfter) {
        const reply = (status, payload, headers = {}) => {
            for (const [name, value] of Object.entries(headers)) res.setHeader(name, value);
            sendJSON(res, status, payload);
        };
        try {
            const operation = Object.hasOwn(routes, target.path) ? routes[target.path] : null;
            if (!operation) throw new AuthReply(404, { status: 'error', error: 'not_found' });
            if (req.method !== 'POST') throw new AuthReply(405, { status: 'error', error: 'method_not_allowed' }, { allow: 'POST' });
            if (!/^application\/json\s*(?:;\s*charset="?utf-8"?\s*)?$/i.test(req.headers['content-type'] || '')) {
                throw new AuthReply(415, { status: 'error', error: 'unsupported_media_type' });
            }
            if (Number(req.headers['content-length']) > authBodyBytes) {
                throw new AuthReply(413, { status: 'error', error: 'request_too_large' }, { connection: 'close' });
            }
            if (req.headers.expect?.toLowerCase() === '100-continue') res.writeContinue();
            let bytes;
            try { bytes = await body(req, authBodyBytes); } catch (error) {
                if (error instanceof HttpError && error.status === 413) throw new AuthReply(413, { status: 'error', error: 'request_too_large' }, { connection: 'close' });
                throw error;
            }
            const input = parseJSON(bytes.toString('utf8'));
            reply(200, operation(input, retryAfter));
        } catch (error) {
            if (res.headersSent || res.destroyed) return;
            if (error instanceof AuthReply) {
                if (error.status === 413 || !req.complete) res.setHeader('connection', 'close');
                reply(error.status, error.payload, error.headers);
            } else {
                console.error('Device authentication request failed');
                res.setHeader('connection', 'close');
                reply(500, { status: 'error', error: 'internal_error' });
            }
        }
    }

    function resolveToken(token) {
        if (!tokenShaped(token)) return null;
        return store.tokenIdentity(hashToken(token), Date.now()) ?? null;
    }

    return {
        handle,
        resolveToken,
        resetWindow: () => perDevice.clear(),
        observed: () => {
            const now = Date.now();
            return [...observed.values()]
                .filter(item => now - item.lastSeen <= observedSeconds * 1000 && !store.device(item.fingerprint))
                .sort((a, b) => b.lastSeen - a.lastSeen)
                .map(item => ({ ...item, firstSeen: new Date(item.firstSeen).toISOString(), lastSeen: new Date(item.lastSeen).toISOString() }));
        },
        forget: fingerprint => observed.delete(fingerprint)
    };
}

const reservedAuthPath = path => typeof path === 'string' && path.split('/')[2]?.toLowerCase() === 'auth';

module.exports = {
    canonicalPublicKey, createDeviceAuth, fingerprint, fingerprintPattern, parseProvisioning, reservedAuthPath,
    signedMessage, tokenShaped, verifySignature, challengeSeconds, pollSeconds, authBodyBytes, deviceRequestsPerMinute,
    challengesPerDevice, challengeCeiling, observedLimit, observedSeconds
};
