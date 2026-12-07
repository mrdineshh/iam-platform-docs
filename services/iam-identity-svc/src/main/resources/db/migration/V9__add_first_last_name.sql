-- First and last name, editable on the user's profile page (docs/specs/user-profile-and-access-SPEC.md). display_name stays and becomes
-- "First Last". Existing users: the current display name is split at its LAST space (no space = all of it is the first name). display_name itself is
-- not changed here. Additive only; the undo script is docs/rollback/identity-V9-undo.sql.
ALTER TABLE users
    ADD COLUMN first_name VARCHAR(127),
    ADD COLUMN last_name  VARCHAR(127);

UPDATE users
SET first_name = CASE WHEN position(' ' in btrim(display_name)) > 0
                      THEN btrim(regexp_replace(btrim(display_name), '\s+\S+$', ''))
                      ELSE btrim(display_name) END,
    last_name  = CASE WHEN position(' ' in btrim(display_name)) > 0
                      THEN substring(btrim(display_name) from '(\S+)$')
                      ELSE '' END;
