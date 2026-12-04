-- Devices silencio has seen, their hostname ('' if none) and when each was last seen (Unix seconds, 0 if never).
CREATE TABLE devices (
    ip        TEXT PRIMARY KEY,
    hostname  TEXT NOT NULL DEFAULT '',
    last_seen INTEGER NOT NULL
) WITHOUT ROWID;

-- One count per hour (Unix time divided by 3600), name and key, where the key is a host or a device and is empty for a total.
CREATE TABLE metrics (
    hour  INTEGER NOT NULL,
    name  TEXT NOT NULL,
    key   TEXT NOT NULL DEFAULT '',
    value INTEGER NOT NULL,
    PRIMARY KEY (hour, name, key)
) WITHOUT ROWID;

-- People who can sign in: a UUID, a username that is unique whatever its case, the password hash ('' if none) and whether they may do everything.
CREATE TABLE users (
    id            TEXT PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL DEFAULT '',
    admin         INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

-- Sign-ins: the user each belongs to (gone when the user is), the hash of its access token and when that expires, the hashes of its refresh token and of the one before (to catch a reused token), and when the sign-in ends (Unix seconds); never the tokens.
CREATE TABLE sessions (
    id                    TEXT PRIMARY KEY,
    user_id               TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    access_hash           TEXT NOT NULL UNIQUE,
    access_expires_at     INTEGER NOT NULL,
    refresh_hash          TEXT NOT NULL UNIQUE,
    previous_refresh_hash TEXT NOT NULL DEFAULT '',
    expires_at            INTEGER NOT NULL
) WITHOUT ROWID;

-- Deleting a user finds their sessions through this, instead of reading the whole table.
CREATE INDEX sessions_user_id ON sessions (user_id);

-- Rulesets downloaded from a URL: the saved file's name without its extension, what the server said about it (ETag and Last-Modified, '' if nothing), when it was last checked and last changed (Unix seconds, 0 if never), its size and why the last check failed ('' if it did not).
CREATE TABLE remote_rulesets (
    url           TEXT PRIMARY KEY,
    key           TEXT NOT NULL UNIQUE,
    etag          TEXT NOT NULL DEFAULT '',
    last_modified TEXT NOT NULL DEFAULT '',
    last_checked  INTEGER NOT NULL DEFAULT 0,
    last_changed  INTEGER NOT NULL DEFAULT 0,
    bytes         INTEGER NOT NULL DEFAULT 0,
    error         TEXT NOT NULL DEFAULT ''
) WITHOUT ROWID;
