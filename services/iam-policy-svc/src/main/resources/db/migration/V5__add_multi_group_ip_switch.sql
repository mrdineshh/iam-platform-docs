-- Per-tenant switch for the multi-group IP restriction (docs/specs/multi-group-ip-SPEC.md). OFF by default: with it off the policy
-- engine behaves exactly as before. Meaningful only on the TENANT-scope row. Additive only; the undo script is
-- docs/rollback/policy-V5-undo.sql.
ALTER TABLE policies
    ADD COLUMN multi_group_ip_enabled BOOLEAN NOT NULL DEFAULT FALSE;
