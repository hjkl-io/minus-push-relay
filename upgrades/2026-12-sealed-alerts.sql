-- For a relay set up before sealed alerts: the two columns that count them.
-- Run once, before deploying the Worker that reads them:
--   npx wrangler d1 execute minus-push-relay --remote --file upgrades/2026-12-sealed-alerts.sql
ALTER TABLE server_devices ADD COLUMN alert_minute INTEGER NOT NULL DEFAULT 0;
ALTER TABLE server_devices ADD COLUMN alert_count INTEGER NOT NULL DEFAULT 0;
