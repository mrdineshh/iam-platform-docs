-- "This user's password was set by an administrator and must be changed at first sign-in" (docs/specs/force-password-change-SPEC.md).
-- Existing users are not marked. It only has an effect while the tenant's switch (iam-policy-svc) is on. Additive only; the undo script is
-- docs/rollback/identity-V7-undo.sql.
ALTER TABLE users
    ADD COLUMN must_change_password BOOLEAN NOT NULL DEFAULT FALSE;
