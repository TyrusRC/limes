-- Public addresses and networks as scan targets.

-- An address a scan of a network found, not one a person declared. It may be scanned only while an approved network
-- covers it.
ALTER TABLE assets ADD COLUMN derived_from_network boolean NOT NULL DEFAULT false;

-- Addresses and networks were never scheduled. Keep it that way for what exists: a person turns a schedule on.
UPDATE assets SET cadence_tier = 'off' WHERE kind IN ('ip', 'cidr');

-- Nor does an upgrade make them scannable: what exists was added before an address could be a scan target. A project
-- admin confirms each one.
UPDATE assets SET active_authorized = false WHERE kind IN ('ip', 'cidr');

-- A declared single address is a target of its own, like a network. Keep the two functions in step.
CREATE OR REPLACE FUNCTION target_members(project bigint) RETURNS TABLE (target_id bigint, asset_id bigint)
LANGUAGE sql STABLE AS $$
    WITH networks AS MATERIALIZED (
        SELECT id, value::inet AS net FROM assets
        WHERE project_id = project AND kind IN ('ip', 'cidr') AND NOT derived_from_network
          AND scope_tier NOT IN ('candidate', 'rejected')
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

CREATE OR REPLACE FUNCTION target_assets(project bigint, target bigint) RETURNS TABLE (asset_id bigint)
LANGUAGE sql STABLE AS $$
    WITH network AS MATERIALIZED (
        SELECT id, value::inet AS net FROM assets
        WHERE project_id = project AND id = target AND kind IN ('ip', 'cidr') AND NOT derived_from_network
          AND scope_tier NOT IN ('candidate', 'rejected')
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
