-- Undo for iam-policy-svc migration V8 (per-user extra allowed IPs). Run against policy_db BEFORE starting an older iam-policy-svc image:
-- Flyway refuses to start an older image on a database that holds a newer migration.
-- Loses only the per-user extra IP lists; nothing else is touched.
BEGIN;
ALTER TABLE policies DROP COLUMN IF EXISTS extra_allowed_cidrs;
DELETE FROM flyway_schema_history WHERE version = '8';
COMMIT;
