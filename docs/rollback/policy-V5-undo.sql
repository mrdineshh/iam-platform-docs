-- Undo for iam-policy-svc migration V5 (multi-group IP switch). Run against policy_db BEFORE starting an older iam-policy-svc image:
-- Flyway refuses to start an older image on a database that holds a newer migration.
-- Loses only the on/off switch the feature added; nothing else is touched.
BEGIN;
ALTER TABLE policies DROP COLUMN IF EXISTS multi_group_ip_enabled;
DELETE FROM flyway_schema_history WHERE version = '5';
COMMIT;
