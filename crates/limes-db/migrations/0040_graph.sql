-- The external attack-surface graph (plan 4.8): nodes over the inventory, edges derived from facts, and the path
-- that made a combination finding. Every row carries project_id and references its parents through
-- (project_id, id), so the database refuses a cross-project edge, node reference or path (invariant 26).

-- Storage buckets become assets; nothing creates them yet, but a bucket is the target of references_backend edges.
ALTER TABLE assets DROP CONSTRAINT assets_kind_check;
ALTER TABLE assets ADD CONSTRAINT assets_kind_check
    CHECK (kind IN ('root_domain', 'hostname', 'ip', 'cidr', 'storage_bucket'));

-- asset: an inventory asset. service: a `ports` fact. tech and external: a value outside the inventory (a
-- technology name, an IP address answering for a host, a CNAME target at a provider). Certificates and
-- subsidiaries join when their tables exist.
CREATE TABLE graph_nodes (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    kind       text   NOT NULL CHECK (kind IN ('asset', 'service', 'tech', 'external')),
    asset_id   bigint,
    fact_id    bigint,
    value      text   CHECK (length(value) BETWEEN 1 AND 300),
    -- Labels of the closed vocabulary (limes_core::finding::Label) that a node of this value carries, e.g. waf.
    labels     text[] NOT NULL DEFAULT '{}',
    CHECK (
        (kind = 'asset' AND asset_id IS NOT NULL AND fact_id IS NULL AND value IS NULL)
        OR (kind = 'service' AND fact_id IS NOT NULL AND asset_id IS NULL AND value IS NULL)
        OR (kind IN ('tech', 'external') AND value IS NOT NULL AND asset_id IS NULL AND fact_id IS NULL)
    ),
    UNIQUE (project_id, id),
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, fact_id) REFERENCES asset_facts (project_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX graph_nodes_asset ON graph_nodes (project_id, asset_id) WHERE kind = 'asset';
CREATE UNIQUE INDEX graph_nodes_service ON graph_nodes (project_id, fact_id) WHERE kind = 'service';
CREATE UNIQUE INDEX graph_nodes_value ON graph_nodes (project_id, kind, value) WHERE kind IN ('tech', 'external');

CREATE TABLE graph_edges (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id  bigint      NOT NULL,
    src_node_id bigint      NOT NULL,
    dst_node_id bigint      NOT NULL,
    kind        text        NOT NULL
                CHECK (kind IN ('resolves_to', 'cname', 'ns', 'mx', 'in_cidr', 'in_asn', 'serves', 'runs',
                                'presents_cert', 'cert_covers', 'fronted_by', 'references_backend',
                                'shares_cert', 'favicon', 'registrant')),
    source      text        NOT NULL CHECK (length(source) BETWEEN 1 AND 50),
    run_id      bigint,
    confidence  real        NOT NULL DEFAULT 1.0 CHECK (confidence BETWEEN 0 AND 1),
    evidence    jsonb       NOT NULL DEFAULT '{}' CHECK (octet_length(evidence::text) <= 4096),
    first_seen  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    state       text        NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'ended')),
    ended_at    timestamptz,
    CHECK ((state = 'ended') = (ended_at IS NOT NULL)),
    CHECK (src_node_id <> dst_node_id),
    UNIQUE (project_id, id),
    UNIQUE (project_id, src_node_id, dst_node_id, kind),
    FOREIGN KEY (project_id, src_node_id) REFERENCES graph_nodes (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, dst_node_id) REFERENCES graph_nodes (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, run_id) REFERENCES scan_runs (project_id, id) ON DELETE SET NULL (run_id)
);
CREATE INDEX graph_edges_src ON graph_edges (project_id, src_node_id) WHERE state = 'active';
CREATE INDEX graph_edges_dst ON graph_edges (project_id, dst_node_id) WHERE state = 'active';

-- The path behind a combination finding. The finding is unique per (anchor asset, rule), so the path is too.
CREATE TABLE attack_paths (
    project_id               bigint      NOT NULL,
    finding_id               bigint      PRIMARY KEY,
    rule_id                  text        NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 200),
    rule_version             integer     NOT NULL CHECK (rule_version >= 1),
    node_ids                 bigint[]    NOT NULL DEFAULT '{}',
    edge_ids                 bigint[]    NOT NULL DEFAULT '{}',
    contributing_finding_ids bigint[]    NOT NULL DEFAULT '{}',
    evaluated_at             timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (project_id, finding_id) REFERENCES findings (project_id, id) ON DELETE CASCADE
);
CREATE INDEX attack_paths_project ON attack_paths (project_id, rule_id);
