-- Undo for iam-tenant-svc migration V18 (per-user app grants). Run against tenant_db BEFORE starting an older iam-tenant-svc image:
-- Flyway refuses to start an older image on a database that holds a newer migration.
-- Loses the extra apps given on user profile pages; OU app access is untouched.
BEGIN;
DROP TABLE IF EXISTS user_app_grants;
DELETE FROM flyway_schema_history WHERE version = '18';
COMMIT;
