-- Bypasses, during which devices go around silencio unfiltered: every device, or the one at device_ip, whose bypass ends when it is forgotten; and when each ends (Unix seconds, 0 if only when the admin ends it).
CREATE TABLE bypasses (
    kind      TEXT NOT NULL CHECK (kind IN ('every_device', 'device')),
    device_ip TEXT UNIQUE REFERENCES devices(ip) ON DELETE CASCADE,
    ends_at   INTEGER NOT NULL DEFAULT 0,
    CHECK ((kind = 'device') = (device_ip IS NOT NULL))
);

-- At most one bypass is for every device.
CREATE UNIQUE INDEX bypasses_every_device ON bypasses (kind) WHERE kind = 'every_device';
