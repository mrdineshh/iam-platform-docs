-- One super admin per company to start with (docs/specs/super-admin-SPEC.md section 4): the earliest-created ADMIN of each tenant becomes SUPER_ADMIN.
-- Every other admin stays ADMIN; a super admin can promote others from the console. The role column already holds free text (VARCHAR(16)).
-- The undo script is docs/rollback/identity-V10-undo.sql (every SUPER_ADMIN back to ADMIN).
UPDATE users u
SET role = 'SUPER_ADMIN'
WHERE u.role = 'ADMIN'
  AND u.id = (
      SELECT f.id FROM users f
      WHERE f.tenant_id = u.tenant_id AND f.role = 'ADMIN'
      ORDER BY f.created_at, f.id
      LIMIT 1
  );
