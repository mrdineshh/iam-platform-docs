-- docs/specs/sign-out-everywhere-SPEC.md: where to send a logout when an admin signs a user out everywhere.
-- Both optional: an app without one is reported as "not supported" (its own session stays until it expires).
ALTER TABLE oidc_clients ADD COLUMN backchannel_logout_uri VARCHAR(1024);
ALTER TABLE saml_sps ADD COLUMN slo_url VARCHAR(1024);
