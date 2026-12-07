-- Undo for iam-identity-svc migration V7 (must_change_password). Run against identity_db BEFORE starting an older iam-identity-svc image:
-- Flyway refuses to start an older image on a database that holds a newer migration.
-- Loses only the "must change" mark the feature added; passwords and everything else are untouched.
BEGIN;
ALTER TABLE users DROP COLUMN IF EXISTS must_change_password;
DELETE FROM flyway_schema_history WHERE version = '7';
COMMIT;
