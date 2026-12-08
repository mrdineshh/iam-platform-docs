-- Undo for iam-identity-svc migration V10 (first super admin). Run against identity_db BEFORE starting an older iam-identity-svc image (an older image cannot
-- read the SUPER_ADMIN role and would fail to load those users). Every super admin becomes a normal admin again; nothing else changes.
BEGIN;
UPDATE users SET role = 'ADMIN' WHERE role = 'SUPER_ADMIN';
DELETE FROM flyway_schema_history WHERE version = '10';
COMMIT;
