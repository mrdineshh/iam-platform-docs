-- Undo for iam-policy-svc migration V6 (force password change switch). Run against policy_db BEFORE starting an older iam-policy-svc image:
-- Flyway refuses to start an older image on a database that holds a newer migration.
-- Loses only the on/off switch the feature added; nothing else is touched.
BEGIN;
ALTER TABLE policies DROP COLUMN IF EXISTS force_password_change_enabled;
DELETE FROM flyway_schema_history WHERE version = '6';
COMMIT;
