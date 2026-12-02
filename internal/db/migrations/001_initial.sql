-- Counts per hour; hours are Unix time divided by 3600.
CREATE TABLE hours (
    hour        INTEGER PRIMARY KEY,
    blocked     INTEGER NOT NULL DEFAULT 0,
    aborted     INTEGER NOT NULL DEFAULT 0,
    rewritten   INTEGER NOT NULL DEFAULT 0,
    allowed     INTEGER NOT NULL DEFAULT 0,
    passthrough INTEGER NOT NULL DEFAULT 0,
    removed     INTEGER NOT NULL DEFAULT 0,
    dns_queries INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

-- Blocked requests per hour and host.
CREATE TABLE hour_hosts (
    hour    INTEGER NOT NULL,
    host    TEXT NOT NULL,
    blocked INTEGER NOT NULL,
    PRIMARY KEY (hour, host)
) WITHOUT ROWID;

-- Blocked requests per hour and device, with the name the device had then.
CREATE TABLE hour_clients (
    hour    INTEGER NOT NULL,
    ip      TEXT NOT NULL,
    name    TEXT NOT NULL DEFAULT '',
    blocked INTEGER NOT NULL,
    PRIMARY KEY (hour, ip)
) WITHOUT ROWID;

-- Names the admin gave devices.
CREATE TABLE device_names (
    ip   TEXT PRIMARY KEY,
    name TEXT NOT NULL
) WITHOUT ROWID;

-- Hosts a device rejected silencio's certificate for, so they are passed through.
CREATE TABLE pinned_hosts (
    client TEXT NOT NULL,
    host   TEXT NOT NULL,
    PRIMARY KEY (client, host)
) WITHOUT ROWID;
