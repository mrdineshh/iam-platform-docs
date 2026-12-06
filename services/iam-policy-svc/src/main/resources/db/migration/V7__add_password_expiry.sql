-- Password expiry (FR-3.3, docs/specs/password-expiry-SPEC.md): after how many days a password must be replaced. NULL or 0 = off (the default).
-- Meaningful only on the TENANT-scope row. Additive only; the undo script is docs/rollback/policy-V7-undo.sql.
ALTER TABLE policies
    ADD COLUMN password_expiry_days INTEGER;
