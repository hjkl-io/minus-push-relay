-- One row per device per address. No address is stored: `account` is a
-- keyed hash of it, so the table says nothing to someone without the key.
CREATE TABLE IF NOT EXISTS devices (
    account TEXT NOT NULL,
    device_token TEXT NOT NULL,
    environment TEXT NOT NULL,
    topic TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    pushed_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (account, device_token)
);

-- One row per device per mail server it is signed in through. The server
-- is given `key` by the device and may ask, with it, for that one device
-- to be told there is news, or handed an alert the server sealed for it.
-- Only a hash of the key is kept. `alert_minute` and `alert_count` say how
-- many sealed alerts the key carried in the minute it last carried one.
-- (A database made before these two columns gets them from
-- `upgrades/2026-12-sealed-alerts.sql`.)
CREATE TABLE IF NOT EXISTS server_devices (
    key_hash TEXT PRIMARY KEY,
    device_token TEXT NOT NULL,
    environment TEXT NOT NULL,
    topic TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    pushed_at INTEGER NOT NULL DEFAULT 0,
    alert_minute INTEGER NOT NULL DEFAULT 0,
    alert_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS server_devices_token ON server_devices (device_token);
