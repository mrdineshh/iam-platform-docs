-- Undo for iam-identity-svc migration V8 (password_changed_at). Run against identity_db BEFORE starting an older iam-identity-svc image:
-- Flyway refuses to start an older image on a database that holds a newer migration.
-- Loses only the "password last changed" dates the feature added; passwords and everything else are untouched.
BEGIN;
ALTER TABLE users DROP COLUMN IF EXISTS password_changed_at;
DELETE FROM flyway_schema_history WHERE version = '8';
COMMIT;
