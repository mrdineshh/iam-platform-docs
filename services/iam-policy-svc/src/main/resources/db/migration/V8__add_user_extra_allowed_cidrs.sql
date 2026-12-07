-- Extra IP locations given to ONE user on their profile page (docs/specs/user-profile-and-access-SPEC.md). Added to whichever allowed-IP list
-- applies to them (their OU's, or the organization's); an organization hard cap still wins and a block at any level still wins. USER-scope rows only.
-- Additive only; the undo script is docs/rollback/policy-V8-undo.sql.
ALTER TABLE policies
    ADD COLUMN extra_allowed_cidrs TEXT;
