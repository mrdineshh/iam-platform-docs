-- Undo for iam-tenant-svc migration V17 (console-managed allowed email domains). Run against tenant_db BEFORE starting an older
-- iam-tenant-svc image: Flyway refuses to start an older image on a database that holds a newer migration.
-- Loses only the managed domain lists the feature added; the personal-Microsoft switch and everything else are untouched.
BEGIN;
ALTER TABLE tenant_browser_controls DROP COLUMN IF EXISTS allowed_identity_domains;
DELETE FROM flyway_schema_history WHERE version = '17';
COMMIT;
