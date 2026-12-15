-- Undo tenant-svc V19 (docs/specs/sign-out-everywhere-SPEC.md). Run against tenant_db, then remove the V19 row from flyway_schema_history.
ALTER TABLE oidc_clients DROP COLUMN IF EXISTS backchannel_logout_uri;
ALTER TABLE saml_sps DROP COLUMN IF EXISTS slo_url;
DELETE FROM flyway_schema_history WHERE version = '19';
