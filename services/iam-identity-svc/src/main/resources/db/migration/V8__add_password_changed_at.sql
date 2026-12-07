-- When each user's password was last set or changed (FR-3.3, docs/specs/password-expiry-SPEC.md). NULL = not recorded yet; the first correct sign-in after
-- expiry is switched on records it. Additive only; the undo script is docs/rollback/identity-V8-undo.sql.
ALTER TABLE users
    ADD COLUMN password_changed_at TIMESTAMPTZ;
