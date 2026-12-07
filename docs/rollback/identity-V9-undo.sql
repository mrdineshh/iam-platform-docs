-- Undo for iam-identity-svc migration V9 (first and last name). Run against identity_db BEFORE starting an older iam-identity-svc image:
-- Flyway refuses to start an older image on a database that holds a newer migration.
-- display_name was never changed by V9; names edited after V9 are kept in display_name, so nothing a person sees is lost.
BEGIN;
ALTER TABLE users DROP COLUMN IF EXISTS first_name, DROP COLUMN IF EXISTS last_name;
DELETE FROM flyway_schema_history WHERE version = '9';
COMMIT;
