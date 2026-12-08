-- 1.1.0: provisioned device identities, single-use challenges and hashed access tokens.
CREATE TABLE devices (
    fingerprint TEXT PRIMARY KEY CHECK (length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'revoked')),
    public_key BLOB,
    metadata TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    approved_at TEXT,
    revoked_at TEXT,
    last_contact_at TEXT,
    last_auth_at TEXT,
    last_seen_at TEXT,
    auth_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE device_challenges (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL REFERENCES devices(fingerprint) ON DELETE CASCADE,
    nonce TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX device_challenges_device ON device_challenges(fingerprint, created_at);
CREATE INDEX device_challenges_expiry ON device_challenges(expires_at);
CREATE TABLE device_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hash TEXT NOT NULL UNIQUE CHECK (length(hash) = 64),
    fingerprint TEXT NOT NULL REFERENCES devices(fingerprint) ON DELETE CASCADE,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX device_tokens_device ON device_tokens(fingerprint, expires_at);
CREATE INDEX device_tokens_expiry ON device_tokens(expires_at);
ALTER TABLE history ADD COLUMN device_id TEXT;
CREATE INDEX history_device ON history(device_id, time DESC);
-- /api/auth/ is now reserved. Keep any earlier rule for reference, but disabled: it can no longer receive traffic.
UPDATE endpoints SET data = json_set(data, '$.enabled', json('false'))
    WHERE lower(json_extract(data, '$.path')) = '/api/auth' OR lower(json_extract(data, '$.path')) LIKE '/api/auth/%';
PRAGMA user_version = 2;
