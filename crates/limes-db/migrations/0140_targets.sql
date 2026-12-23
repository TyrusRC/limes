-- Target management: the per-project option to approve names under an owned root without review, and one definition
-- of "under an owned root" for every query that needs it.
ALTER TABLE projects ADD COLUMN auto_approve_in_scope boolean NOT NULL DEFAULT false;

-- True when `host` is an owned root domain of the project or a name below one. The match is on a label boundary, as in
-- `limes_core::asset::is_within_root`.
CREATE FUNCTION is_under_owned_root(project bigint, host text) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM assets r
        WHERE r.project_id = project AND r.kind = 'root_domain' AND r.scope_tier = 'owned_root'
          AND (host = r.value OR right(host, length(r.value) + 1) = '.' || r.value))
$$;
