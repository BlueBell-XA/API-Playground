'use strict';

const { mkdirSync, readFileSync, readdirSync, unlinkSync } = require('node:fs');
const { join } = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { endpoint, examples, fileRefs, uuid } = require('./model');

const encode = JSON.stringify;
const decode = JSON.parse;
const rowEndpoint = row => row && { ...decode(row.data), id: row.id, hits: row.hits, sequence: row.sequence };
const rowFile = row => row && { ...decode(row.data), id: row.id, size: row.size };
const ruleOrder = " ORDER BY CAST(json_extract(data,'$.priority') AS INTEGER) DESC, id";
const ruleCacheBytes = 8 * 1024 ** 2;

function openStore(config) {
    mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
    const filesDir = join(config.dataDir, 'files');
    mkdirSync(filesDir, { recursive: true, mode: 0o700 });
    const db = new DatabaseSync(join(config.dataDir, 'playground.sqlite'), { timeout: 5000 });
    db.exec('PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON;');
    let cachedRules;

    function transaction(operation) {
        db.exec('BEGIN IMMEDIATE');
        try {
            const result = operation();
            db.exec('COMMIT');
            return result;
        } catch (error) {
            db.exec('ROLLBACK');
            cachedRules = undefined;
            throw error;
        }
    }

    const directory = join(__dirname, 'migrations');
    const migrations = readdirSync(directory).filter(name => /^\d{3}\.sql$/.test(name)).sort();
    transaction(() => {
        const version = db.prepare('PRAGMA user_version').get().user_version;
        if (version > migrations.length) throw new Error('Database is newer than this application');
        for (const migration of migrations.slice(version)) db.exec(readFileSync(join(directory, migration), 'utf8'));
        if (version === 0) {
            const insert = db.prepare('INSERT INTO endpoints(data) VALUES (?)');
            for (const example of examples) insert.run(encode(endpoint(example, config)));
        }
    });
    const filePath = id => {
        if (!uuid.test(id)) throw new Error('Invalid file identifier');
        return join(filesDir, id);
    };
    const query = (sql, ...args) => db.prepare(sql).all(...args);
    const run = (sql, ...args) => db.prepare(sql).run(...args);
    const get = (sql, ...args) => db.prepare(sql).get(...args);
    function writeRules(sql, ...args) {
        const result = run(sql, ...args);
        cachedRules = undefined;
        return result;
    }
    function* rules(method) {
        if (cachedRules === undefined) {
            const { bytes } = get('SELECT COALESCE(SUM(octet_length(data)),0) AS bytes FROM endpoints');
            // Stream matching rows from SQLite when the decoded cache would be too large.
            cachedRules = bytes <= ruleCacheBytes
                ? query('SELECT id,data FROM endpoints' + ruleOrder).map(rowEndpoint)
                : null;
        }
        if (cachedRules) {
            for (const rule of cachedRules) if (rule.enabled && rule.method === method) yield rule;
        } else {
            const statement = db.prepare("SELECT id,data FROM endpoints WHERE json_extract(data,'$.enabled')=1 AND json_extract(data,'$.method')=?" + ruleOrder);
            for (const row of statement.iterate(method)) yield rowEndpoint(row);
        }
    }
    for (const name of readdirSync(filesDir)) {
        const id = name.replace(/\.part$/, '');
        if (uuid.test(id) && (id !== name || !get('SELECT id FROM files WHERE id=?', id))) unlinkSync(join(filesDir, name));
    }

    return {
        transaction, filePath,
        close: () => db.close(),
        ready: () => get('SELECT 1 AS ready').ready === 1,
        config: () => {
            const { value } = get("SELECT value FROM settings WHERE key='application'") ?? {};
            const saved = value ? decode(value) : {};
            const current = { ...config.defaults, ...saved };
            for (const [key, limit] of Object.entries(config.defaults)) {
                if (typeof limit === 'number') current[key] = Math.min(current[key], limit);
            }
            return current;
        },
        saveSettings: value => run("INSERT INTO settings VALUES ('application', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", encode(value)),
        endpoints: () => query('SELECT * FROM endpoints' + ruleOrder).map(rowEndpoint),
        rules,
        endpoint: id => rowEndpoint(get('SELECT * FROM endpoints WHERE id=?', id)),
        create: value => writeRules('INSERT INTO endpoints(data) VALUES (?)', encode(value)).lastInsertRowid,
        update: (id, value) => writeRules('UPDATE endpoints SET data=?, sequence=0 WHERE id=?', encode(value), id).changes,
        reset: id => run('UPDATE endpoints SET hits=0, sequence=0 WHERE id=?', id).changes,
        deleteEndpoint: id => writeRules('DELETE FROM endpoints WHERE id=?', id).changes,
        clearEndpoints: () => writeRules('DELETE FROM endpoints'),
        queue: (id, value) => run('INSERT INTO queued(endpoint_id,data) VALUES (?,?)', id, encode(value)),
        queued: id => query('SELECT id,data FROM queued WHERE endpoint_id=? ORDER BY id', id).map(row => ({ id: row.id, response: decode(row.data) })),
        cancelQueued: (id, item) => run('DELETE FROM queued WHERE endpoint_id=? AND id=?', id, item).changes,
        hit: id => transaction(() => {
            const hit = get('UPDATE endpoints SET hits=hits+1 WHERE id=? RETURNING hits, sequence', id);
            const queued = get('DELETE FROM queued WHERE id=(SELECT id FROM queued WHERE endpoint_id=? ORDER BY id LIMIT 1) RETURNING data', id);
            if (!queued) run('UPDATE endpoints SET sequence=sequence+1 WHERE id=?', id);
            return { ...hit, queued: queued && decode(queued.data) };
        }),
        files: () => query("SELECT * FROM files ORDER BY json_extract(data,'$.uploadedAt') DESC").map(rowFile),
        file: id => rowFile(get('SELECT * FROM files WHERE id=?', id)),
        addFile: (id, size, value) => run('INSERT INTO files VALUES (?,?,?)', id, encode(value), size),
        editFile: (id, value) => run('UPDATE files SET data=? WHERE id=?', encode(value), id),
        deleteFile: id => run('DELETE FROM files WHERE id=?', id),
        used: () => get('SELECT COALESCE(SUM(size),0) AS bytes FROM files').bytes,
        references: id => {
            const direct = query('SELECT * FROM endpoints').map(rowEndpoint).filter(item => fileRefs(item.response).includes(id));
            const queued = new Set(query('SELECT endpoint_id, data FROM queued').filter(item => fileRefs(decode(item.data)).includes(id)).map(item => item.endpoint_id));
            return [...new Set([...direct.map(item => item.id), ...queued])];
        },
        record: entry => run(
            'INSERT INTO history(id,time,endpoint_id,method,path,status,data,device_id) VALUES (?,?,?,?,?,?,?,?) ' +
            'ON CONFLICT(id) DO UPDATE SET status=excluded.status,data=excluded.data',
            entry.id, entry.time, entry.endpointId ?? null, entry.method, entry.path, entry.status ?? null, encode(entry), entry.device?.id ?? null
        ),
        history: ({ method, status, endpointId, deviceId, from, to, search, before, limit = 100 }) => {
            const filters = [];
            const args = [];
            function add(condition, value) {
                filters.push(condition);
                args.push(value);
            }
            if (method) add('method=?', method);
            if (status) add('status=?', Number(status));
            if (endpointId) add('endpoint_id=?', Number(endpointId));
            if (deviceId) add('device_id=?', deviceId);
            if (from) add('time>=?', from);
            if (to) add('time<=?', to);
            if (search) add('instr(lower(data),lower(?))>0', search);
            if (before) add('rowid<?', Number(before));
            const where = filters.length ? ' WHERE ' + filters.join(' AND ') : '';
            return query('SELECT rowid AS cursor,id,time,endpoint_id AS endpointId,device_id AS deviceId,method,path,status,' +
                "json_extract(data,'$.device.name') AS deviceName," +
                "json_extract(data,'$.state') AS state,json_extract(data,'$.latencyMs') AS latencyMs," +
                "json_extract(data,'$.endpoint') AS endpoint,json_extract(data,'$.fault') AS fault" +
                ' FROM history' + where + ' ORDER BY rowid DESC LIMIT ?', ...args, limit);
        },
        log: id => {
            const row = get('SELECT data FROM history WHERE id=?', id);
            return row && decode(row.data);
        },
        clearHistory: () => run('DELETE FROM history'),
        prune: ({ retentionDays, maxEntries }) => {
            run('DELETE FROM history WHERE time < ?', new Date(Date.now() - retentionDays * 86400000).toISOString());
            run('DELETE FROM history WHERE rowid <= (SELECT rowid FROM history ORDER BY rowid DESC LIMIT 1 OFFSET ?)', maxEntries);
        },
        totals: () => get('SELECT requests, successful, failed FROM totals WHERE id=1'),
        traffic: () => {
            const minute = Math.floor(Date.now() / 60000);
            const rows = query("SELECT substr(time,1,16) AS minute,count(*) AS count FROM history WHERE time >= ? GROUP BY minute",
                new Date((minute - 11) * 60000).toISOString());
            const counts = new Map(rows.map(row => [row.minute, row.count]));
            return Array.from({ length: 12 }, (_, i) => counts.get(new Date((minute - 11 + i) * 60000).toISOString().slice(0, 16)) ?? 0);
        },
        count: status => run('UPDATE totals SET requests=requests+1,successful=successful+?,failed=failed+? WHERE id=1', Number(status >= 200 && status < 400), Number(!(status >= 200 && status < 400))),
        ...deviceStore({ query, run, get, transaction }),
        recoverPending: () => run("UPDATE history SET data=json_set(data,'$.state','interrupted') WHERE json_extract(data,'$.state')='pending'")
    };
}

const rowDevice = row => row && {
    fingerprint: row.fingerprint, name: row.name, status: row.status, publicKey: row.public_key ? Buffer.from(row.public_key) : null,
    metadata: decode(row.metadata), createdAt: row.created_at, approvedAt: row.approved_at, revokedAt: row.revoked_at,
    lastContactAt: row.last_contact_at, lastAuthAt: row.last_auth_at, lastSeenAt: row.last_seen_at, authCount: row.auth_count,
    activeTokens: row.active_tokens ?? 0, tokenExpiresAt: row.token_expires_at ? new Date(row.token_expires_at).toISOString() : null
};

// Device registry, single-use challenges and SHA-256 hashes of issued access tokens.
// Expiry columns hold server epoch milliseconds. Plaintext tokens are never passed to this layer.
function deviceStore({ query, run, get, transaction }) {
    const withTokens = 'SELECT d.*, (SELECT count(*) FROM device_tokens t WHERE t.fingerprint=d.fingerprint AND t.expires_at>?) AS active_tokens,' +
        ' (SELECT max(expires_at) FROM device_tokens t WHERE t.fingerprint=d.fingerprint AND t.expires_at>?) AS token_expires_at FROM devices d';
    const iso = ms => new Date(ms).toISOString();
    return {
        devices: (now = Date.now()) => query(withTokens + ' ORDER BY d.created_at DESC, d.fingerprint', now, now).map(rowDevice),
        device: (fingerprint, now = Date.now()) => rowDevice(get(withTokens + ' WHERE d.fingerprint=?', now, now, fingerprint)),
        deviceCount: () => get('SELECT count(*) AS count FROM devices').count,
        addDevice: (fingerprint, name, approved, now = Date.now()) => run(
            'INSERT INTO devices(fingerprint,name,status,created_at,approved_at) VALUES (?,?,?,?,?)',
            fingerprint, name, approved ? 'approved' : 'pending', iso(now), approved ? iso(now) : null).changes,
        renameDevice: (fingerprint, name) => run('UPDATE devices SET name=? WHERE fingerprint=?', name, fingerprint).changes,
        approveDevice: (fingerprint, now = Date.now()) => run(
            "UPDATE devices SET status='approved',approved_at=?,revoked_at=NULL WHERE fingerprint=?", iso(now), fingerprint).changes,
        revokeDevice: (fingerprint, now = Date.now()) => transaction(() => {
            const changed = run("UPDATE devices SET status='revoked',revoked_at=? WHERE fingerprint=?", iso(now), fingerprint).changes;
            run('DELETE FROM device_tokens WHERE fingerprint=?', fingerprint);
            run('DELETE FROM device_challenges WHERE fingerprint=?', fingerprint);
            return changed;
        }),
        deleteDevice: fingerprint => run('DELETE FROM devices WHERE fingerprint=?', fingerprint).changes,
        deviceContact: (fingerprint, publicKey, metadata, now = Date.now()) => run(
            'UPDATE devices SET public_key=COALESCE(public_key,?),metadata=?,last_contact_at=? WHERE fingerprint=?',
            publicKey, encode(metadata), iso(now), fingerprint).changes,
        // Returns false when the deployment-wide ceiling of outstanding challenges is reached.
        issueChallenge: ({ id, fingerprint, nonce, now, expiresAt, perDevice, ceiling }) => transaction(() => {
            run('DELETE FROM device_challenges WHERE expires_at<=?', now);
            if (get('SELECT count(*) AS count FROM device_challenges').count >= ceiling) return false;
            run('INSERT INTO device_challenges(id,fingerprint,nonce,created_at,expires_at) VALUES (?,?,?,?,?)', id, fingerprint, nonce, now, expiresAt);
            run('DELETE FROM device_challenges WHERE fingerprint=? AND id NOT IN ' +
                '(SELECT id FROM device_challenges WHERE fingerprint=? ORDER BY created_at DESC, rowid DESC LIMIT ?)', fingerprint, fingerprint, perDevice);
            return true;
        }),
        // Deleting with RETURNING consumes the challenge atomically, whatever the verification outcome.
        consumeChallenge: (id, fingerprint, now = Date.now()) => {
            const row = get('DELETE FROM device_challenges WHERE id=? AND fingerprint=? RETURNING nonce, expires_at', id, fingerprint);
            return row && row.expires_at > now ? row.nonce : null;
        },
        issueToken: ({ fingerprint, hash, now, expiresAt, limit }) => transaction(() => {
            if (!get("SELECT 1 AS ok FROM devices WHERE fingerprint=? AND status='approved'", fingerprint)) return false;
            run('DELETE FROM device_tokens WHERE fingerprint=? AND expires_at<=?', fingerprint, now);
            run('INSERT INTO device_tokens(hash,fingerprint,issued_at,expires_at) VALUES (?,?,?,?)', hash, fingerprint, now, expiresAt);
            run('DELETE FROM device_tokens WHERE fingerprint=? AND id NOT IN ' +
                '(SELECT id FROM device_tokens WHERE fingerprint=? ORDER BY id DESC LIMIT ?)', fingerprint, fingerprint, limit);
            run('UPDATE devices SET last_auth_at=?,auth_count=auth_count+1 WHERE fingerprint=?', iso(now), fingerprint);
            return true;
        }),
        tokenIdentity: (hash, now = Date.now()) => get(
            'SELECT d.fingerprint AS id, d.name AS name FROM device_tokens t JOIN devices d ON d.fingerprint=t.fingerprint ' +
            "WHERE t.hash=? AND t.expires_at>? AND d.status='approved'", hash, now),
        touchDevice: (fingerprint, now = Date.now()) => run('UPDATE devices SET last_seen_at=? WHERE fingerprint=?', iso(now), fingerprint),
        deviceTokens: (fingerprint, now = Date.now()) => query(
            'SELECT id, issued_at, expires_at FROM device_tokens WHERE fingerprint=? AND expires_at>? ORDER BY id DESC', fingerprint, now
        ).map(row => ({ id: row.id, issuedAt: iso(row.issued_at), expiresAt: iso(row.expires_at) })),
        revokeTokens: fingerprint => run('DELETE FROM device_tokens WHERE fingerprint=?', fingerprint).changes,
        revokeToken: (fingerprint, id) => run('DELETE FROM device_tokens WHERE fingerprint=? AND id=?', fingerprint, id).changes,
        pruneAuth: (now = Date.now()) => {
            run('DELETE FROM device_challenges WHERE expires_at<=?', now);
            run('DELETE FROM device_tokens WHERE expires_at<=?', now);
        }
    };
}

module.exports = { openStore };
