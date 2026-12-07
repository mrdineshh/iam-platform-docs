-- Undo for the owner-approved IP-only -> user-profile data migration of 2026-12-07 (docs/specs/user-profile-and-access-SPEC.md, section 3).
-- Run each block against the database named in its heading. The backup tables were created by the migration itself.

-- ===== identity_db
BEGIN;
UPDATE groups g SET kind = b.kind FROM backup_20261207_ip_only_groups b WHERE g.id = b.id;
INSERT INTO user_ip_groups SELECT * FROM backup_20261207_user_ip_groups ON CONFLICT DO NOTHING;
UPDATE users u SET group_id = b.group_id FROM backup_20261207_rs_group b WHERE u.id = b.id;
COMMIT;

-- ===== policy_db
BEGIN;
-- GRT insurancehelpdesk@grtjewels.com: remove the extra IPs copied from "Entire Group ip".
UPDATE policies SET extra_allowed_cidrs = NULL, updated_at = now()
 WHERE scope = 'USER' AND scope_id = '09001584-65f1-45a2-86a3-f4c3b56b9aeb';
-- Econz jm@demo.econz.net: the row was created by the migration; remove its IP list (keeps any 2FA override set later).
UPDATE policies SET allowed_cidrs = NULL, updated_at = now()
 WHERE scope = 'USER' AND scope_id = '710cf1f6-473a-4e54-a271-2b3213c977af';
COMMIT;
