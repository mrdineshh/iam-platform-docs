-- docs/specs/device-network-check-SPEC.md: sign a user out when their enrolled laptop reports a public IP their rules do not allow.
-- One row per tenant; no row means the rule is off (the default).
CREATE TABLE tenant_device_network_rule (
    tenant_id                  UUID         PRIMARY KEY,
    sign_out_on_network_change BOOLEAN      NOT NULL DEFAULT FALSE,
    updated_at                 TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_by                 VARCHAR(64)  NULL
);

-- The last public IP of this laptop that received a conclusive answer from the PEP. Only a change is checked again.
ALTER TABLE iam_device_heartbeats ADD COLUMN last_checked_ip VARCHAR(64);
