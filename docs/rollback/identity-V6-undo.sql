-- Undo for iam-identity-svc migration V6 (IP-only groups). Run against identity_db BEFORE starting an older iam-identity-svc image:
-- Flyway refuses to start an older image on a database that holds a newer migration.
-- Loses only what the feature added (IP-only memberships and the group kind). Users, groups and passwords are untouched.
-- Any group that was marked IP_ONLY simply becomes an ordinary group again once the column is gone.
BEGIN;
DROP TABLE IF EXISTS user_ip_groups;
ALTER TABLE groups DROP COLUMN IF EXISTS kind;
DELETE FROM flyway_schema_history WHERE version = '6';
COMMIT;
