-- Apps given to ONE person on their profile page, on top of their OU's apps (docs/specs/user-profile-and-access-SPEC.md).
-- app_kind is 'oidc' or 'saml'; app_id is the OIDC client or SAML SP id. Additive only; the undo script is docs/rollback/tenant-V18-undo.sql.
CREATE TABLE user_app_grants (
    id         UUID PRIMARY KEY,
    tenant_id  UUID        NOT NULL,
    user_id    UUID        NOT NULL,
    app_kind   VARCHAR(8)  NOT NULL CHECK (app_kind IN ('oidc', 'saml')),
    app_id     UUID        NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX idx_user_app_grants_unique ON user_app_grants (user_id, app_kind, app_id);
CREATE INDEX idx_user_app_grants_app ON user_app_grants (app_kind, app_id);
