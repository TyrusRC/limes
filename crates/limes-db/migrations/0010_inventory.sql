-- Inventory: assets, their current facts, the history of changed facts, and change events.
-- Every child table carries project_id and references its parent through (project_id, id), so the database itself
-- refuses a row that points at another project's parent (plan section 4.1).
CREATE TABLE assets (
    id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id        bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    kind              text        NOT NULL CHECK (kind IN ('root_domain', 'hostname', 'ip', 'cidr')),
    value             text        NOT NULL CHECK (length(value) BETWEEN 1 AND 253),
    parent_id         bigint,
    scope_tier        text        NOT NULL
                      CHECK (scope_tier IN ('owned_root', 'owned_host', 'co_brand', 'candidate', 'rejected')),
    active_authorized boolean     NOT NULL DEFAULT false,
    state             text        NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'missing', 'stale', 'retired')),
    cadence_tier      text        NOT NULL DEFAULT 'standard'
                      CHECK (cadence_tier IN ('crown_jewel', 'standard', 'inactive', 'off')),
    confidence        real        NOT NULL DEFAULT 1.0 CHECK (confidence BETWEEN 0 AND 1),
    first_seen        timestamptz NOT NULL DEFAULT now(),
    last_seen         timestamptz NOT NULL DEFAULT now(),
    missed_count      integer     NOT NULL DEFAULT 0 CHECK (missed_count >= 0),
    next_scan_at      timestamptz,
    added_by          bigint      REFERENCES users (id) ON DELETE SET NULL,
    decision_reason   text        CHECK (length(decision_reason) <= 500),
    UNIQUE (project_id, id),
    UNIQUE (project_id, kind, value),
    FOREIGN KEY (project_id, parent_id) REFERENCES assets (project_id, id) ON DELETE SET NULL (parent_id)
);
CREATE INDEX assets_scope ON assets (project_id, scope_tier, state);
CREATE INDEX assets_due ON assets (next_scan_at) WHERE cadence_tier <> 'off';

-- The current state: one row per fact, e.g. (http, 'https:443') or (tech, 'nginx').
CREATE TABLE asset_facts (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint      NOT NULL,
    asset_id   bigint      NOT NULL,
    kind       text        NOT NULL CHECK (kind IN ('dns', 'http', 'tls', 'ports', 'tech', 'whois', 'cdn')),
    key        text        NOT NULL CHECK (length(key) BETWEEN 1 AND 300),
    value      jsonb       NOT NULL,
    value_hash bytea       NOT NULL CHECK (octet_length(value_hash) = 32),
    source     text        NOT NULL CHECK (length(source) BETWEEN 1 AND 50),
    first_seen timestamptz NOT NULL DEFAULT now(),
    last_seen  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, id),
    UNIQUE (asset_id, kind, key),
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE
);

-- Only changes are written, so this grows with churn, not with the number of scans.
CREATE TABLE asset_fact_history (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint      NOT NULL,
    asset_id   bigint      NOT NULL,
    kind       text        NOT NULL,
    key        text        NOT NULL,
    value      jsonb       NOT NULL,
    valid_from timestamptz NOT NULL,
    valid_to   timestamptz NOT NULL DEFAULT now(),
    source     text        NOT NULL,
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE
);
CREATE INDEX asset_fact_history_asset ON asset_fact_history (asset_id, valid_to DESC);

CREATE TABLE change_events (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint      NOT NULL,
    kind       text        NOT NULL CHECK (length(kind) BETWEEN 1 AND 60),
    asset_id   bigint,
    severity   smallint    NOT NULL DEFAULT 0 CHECK (severity BETWEEN 0 AND 4),
    title      text        NOT NULL CHECK (length(title) <= 300),
    detail     jsonb       NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE
);
CREATE INDEX change_events_project ON change_events (project_id, created_at DESC);
