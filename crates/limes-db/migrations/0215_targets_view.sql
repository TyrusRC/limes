-- The Targets pages. A target is a root domain or a network; one definition of "what lies under it" serves the
-- per-target counts and the `target` filter of the asset and finding lists, so a count and the list behind it agree.

-- Every (target, asset) pair of one project. A target holds itself; a root domain also the host names below it
-- (matched on a label boundary), a network also the addresses and networks inside it. Candidate and rejected assets
-- are never targets; candidates, rejected and retired assets are also left out below one. Host names are matched by
-- joining their suffixes to the roots, so the cost does not grow with the number of roots times the number of hosts.
-- Addresses are cast from text once each, not once per network and address.
CREATE FUNCTION target_members(project bigint) RETURNS TABLE (target_id bigint, asset_id bigint)
LANGUAGE sql STABLE AS $$
    WITH networks AS MATERIALIZED (
        SELECT id, value::inet AS net FROM assets
        WHERE project_id = project AND kind = 'cidr' AND scope_tier NOT IN ('candidate', 'rejected')
    ), addresses AS MATERIALIZED (
        SELECT id, value::inet AS address, scope_tier NOT IN ('candidate', 'rejected') AND state <> 'retired' AS counts
        FROM assets WHERE project_id = project AND kind IN ('ip', 'cidr')
    )
    SELECT t.id, a.id
    FROM assets a
    CROSS JOIN LATERAL (SELECT string_to_array(a.value, '.') AS parts) name
    CROSS JOIN LATERAL generate_series(1, cardinality(name.parts)) AS start
    JOIN assets t ON t.project_id = project AND t.kind = 'root_domain'
                 AND t.scope_tier NOT IN ('candidate', 'rejected')
                 AND t.value = array_to_string(name.parts[start:], '.')
    WHERE a.project_id = project AND a.kind IN ('root_domain', 'hostname')
      AND (a.id = t.id OR (a.scope_tier NOT IN ('candidate', 'rejected') AND a.state <> 'retired'))
    UNION ALL
    SELECT n.id, a.id
    FROM networks n
    JOIN addresses a ON a.address <<= n.net AND (a.id = n.id OR a.counts)
$$;

-- The same pairs for one target only: compares each name with that one root instead of expanding every suffix.
-- Keep the rules in step with target_members.
CREATE FUNCTION target_assets(project bigint, target bigint) RETURNS TABLE (asset_id bigint)
LANGUAGE sql STABLE AS $$
    WITH network AS MATERIALIZED (
        SELECT id, value::inet AS net FROM assets
        WHERE project_id = project AND id = target AND kind = 'cidr' AND scope_tier NOT IN ('candidate', 'rejected')
    ), addresses AS MATERIALIZED (
        SELECT id, value::inet AS address, scope_tier NOT IN ('candidate', 'rejected') AND state <> 'retired' AS counts
        FROM assets WHERE project_id = project AND kind IN ('ip', 'cidr') AND EXISTS (SELECT 1 FROM network)
    )
    SELECT a.id
    FROM assets t
    JOIN assets a ON a.project_id = t.project_id AND a.kind IN ('root_domain', 'hostname')
                 AND (a.value = t.value OR right(a.value, length(t.value) + 1) = '.' || t.value)
    WHERE t.project_id = project AND t.id = target AND t.kind = 'root_domain'
      AND t.scope_tier NOT IN ('candidate', 'rejected')
      AND (a.id = t.id OR (a.scope_tier NOT IN ('candidate', 'rejected') AND a.state <> 'retired'))
    UNION ALL
    SELECT a.id
    FROM network n
    JOIN addresses a ON a.address <<= n.net AND (a.id = n.id OR a.counts)
$$;

-- The newest runs of one target.
CREATE INDEX scan_runs_root ON scan_runs (project_id, root_asset_id, id DESC);
