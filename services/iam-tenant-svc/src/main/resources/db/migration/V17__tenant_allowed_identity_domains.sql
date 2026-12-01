-- Console-managed allowed email domains for the endpoint agent (docs/specs/console-allowed-domains-SPEC.md).
-- NULL = not managed from the console (each laptop keeps the list from its installer); '' = managed and empty (restriction off);
-- 'a.com,b.com' = the managed list (lower-case, sorted). Additive only; the undo script is docs/rollback/tenant-V17-undo.sql.
ALTER TABLE tenant_browser_controls ADD COLUMN allowed_identity_domains TEXT NULL;
