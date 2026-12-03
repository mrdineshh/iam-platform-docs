-- Per-tenant switch: a user whose password an administrator set must choose a new one at first sign-in
-- (docs/specs/force-password-change-SPEC.md). OFF by default: with it off nothing changes for anyone. Meaningful only on the TENANT-scope row.
-- Additive only; the undo script is docs/rollback/policy-V6-undo.sql.
ALTER TABLE policies
    ADD COLUMN force_password_change_enabled BOOLEAN NOT NULL DEFAULT FALSE;
