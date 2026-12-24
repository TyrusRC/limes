-- The Targets pages. A target is a root domain or a network; one definition of "what lies under it" serves the
-- per-target counts and the `target` filter of the asset and finding lists, so a count and the list behind it agree.

-- Every (target, asset) pair of one project. A target holds itself; a root domain also the host names below it
-- (matched on a label boundary), a network also the addresses and networks inside it. Candidates, rejected and
-- retired assets are left out, except the target itself. Host names are matched by joining their suffixes to the
-- roots, so the cost does not grow with the number of roots times the number of hosts.
CREATE FUNCTION target_members(project bigint) RETURNS TABLE (target_id bigint, asset_id bigint)
LANGUAGE sql STABLE AS $$
    SELECT t.id, a.id
    FROM assets a
    CROSS JOIN LATERAL (SELECT string_to_array(a.value, '.') AS parts) name
    CROSS JOIN LATERAL generate_series(1, cardinality(name.parts)) AS start
    JOIN assets t ON t.project_id = project AND t.kind = 'root_domain'
                 AND t.value = array_to_string(name.parts[start:], '.')
    WHERE a.project_id = project AND a.kind IN ('root_domain', 'hostname')
      AND (a.id = t.id OR (a.scope_tier NOT IN ('candidate', 'rejected') AND a.state <> 'retired'))
    UNION ALL
    SELECT t.id, a.id
    FROM assets t
    JOIN assets a ON a.project_id = t.project_id AND a.kind IN ('ip', 'cidr')
    -- The casts run only for the kinds whose values are addresses.
    WHERE t.project_id = project AND t.kind = 'cidr'
      AND CASE WHEN t.kind = 'cidr' AND a.kind IN ('ip', 'cidr') THEN a.value::inet <<= t.value::inet ELSE false END
      AND (a.id = t.id OR (a.scope_tier NOT IN ('candidate', 'rejected') AND a.state <> 'retired'))
$$;

-- The newest runs of one target.
CREATE INDEX scan_runs_root ON scan_runs (project_id, root_asset_id, id DESC);
