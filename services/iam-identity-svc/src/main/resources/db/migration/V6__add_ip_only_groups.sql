-- Multi-group IP restriction (docs/specs/multi-group-ip-SPEC.md). Additive only: nothing is dropped or rewritten.
-- groups.kind: STANDARD (today's groups) or IP_ONLY (decides sign-in networks only, gives no app access).
-- user_ip_groups: a user's IP-only groups, any number. users.group_id stays the user's one main group and the only source of app access.
-- Undo script: docs/rollback/identity-V6-undo.sql.
ALTER TABLE groups ADD COLUMN kind VARCHAR(16) NOT NULL DEFAULT 'STANDARD';

CREATE TABLE user_ip_groups (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL,
    user_id     UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    group_id    UUID NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX idx_user_ip_groups_user_group ON user_ip_groups (user_id, group_id);
CREATE INDEX idx_user_ip_groups_group_id ON user_ip_groups (group_id);
CREATE INDEX idx_user_ip_groups_tenant_id ON user_ip_groups (tenant_id);
