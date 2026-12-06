-- Undo for iam-policy-svc migration V7 (password expiry setting). Run against policy_db BEFORE starting an older iam-policy-svc image:
-- Flyway refuses to start an older image on a database that holds a newer migration.
-- Loses only the expiry setting the feature added; nothing else is touched.
BEGIN;
ALTER TABLE policies DROP COLUMN IF EXISTS password_expiry_days;
DELETE FROM flyway_schema_history WHERE version = '7';
COMMIT;
