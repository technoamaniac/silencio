-- Devices silencio has seen, and when each was last seen (Unix seconds, 0 if never).
CREATE TABLE devices (
    ip        TEXT PRIMARY KEY,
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
