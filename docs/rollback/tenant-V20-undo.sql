-- Undo tenant-svc V20 (docs/specs/device-network-check-SPEC.md). Run against tenant_db, then remove the V20 row from flyway_schema_history.
ALTER TABLE iam_device_heartbeats DROP COLUMN IF EXISTS last_checked_ip;
DROP TABLE IF EXISTS tenant_device_network_rule;
DELETE FROM flyway_schema_history WHERE version = '20';
