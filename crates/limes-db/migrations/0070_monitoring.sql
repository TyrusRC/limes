-- Monitoring (M5, reduced): recurring monitor schedules per root, Certificate Transparency sightings, per-root
-- provider cursors and the global state of each third-party feed (budget and backoff).
-- Project-owned tables carry project_id and reference their parents through (project_id, id), as in 0010.

-- One row per (root asset, monitor kind). `enabled` is the per-root on/off switch of the settings page; the
-- scheduler creates missing rows for owned roots and enqueues a job when `next_run_at` has passed.
CREATE TABLE schedules (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id  bigint      NOT NULL,
    asset_id    bigint      NOT NULL,
    kind        text        NOT NULL CHECK (kind IN ('monitor.ct', 'monitor.dns')),
    enabled     boolean     NOT NULL DEFAULT true,
    next_run_at timestamptz NOT NULL DEFAULT now(),
    last_run_at timestamptz,
    UNIQUE (project_id, asset_id, kind),
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE
);
CREATE INDEX schedules_due ON schedules (next_run_at) WHERE enabled;

-- A certificate seen in Certificate Transparency for a root of the project. `names` holds at most 100 names under
-- the root (wildcards included, as text); everything else is only counted in `other_names`.
CREATE TABLE cert_sightings (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id    bigint      NOT NULL,
    asset_id      bigint      NOT NULL,
    tbs_sha256    bytea       NOT NULL CHECK (octet_length(tbs_sha256) = 32),
    cert_sha256   bytea       CHECK (cert_sha256 IS NULL OR octet_length(cert_sha256) = 32),
    names         text[]      NOT NULL CHECK (cardinality(names) <= 100),
    other_names   integer     NOT NULL DEFAULT 0 CHECK (other_names >= 0),
    wildcard      boolean     NOT NULL DEFAULT false,
    issuer        text        CHECK (length(issuer) <= 300),
    not_before    timestamptz,
    not_after     timestamptz,
    log_uri       text        CHECK (length(log_uri) <= 300),
    entry_index   bigint,
    source        text        NOT NULL CHECK (length(source) BETWEEN 1 AND 50),
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, tbs_sha256),
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE
);
CREATE INDEX cert_sightings_recent ON cert_sightings (project_id, first_seen_at DESC);

-- Where a provider's feed stopped for one root: the next poll resumes from `cursor`.
CREATE TABLE provider_cursors (
    project_id bigint      NOT NULL,
    provider   text        NOT NULL CHECK (length(provider) BETWEEN 1 AND 50),
    asset_id   bigint      NOT NULL,
    cursor     jsonb       NOT NULL DEFAULT '{}',
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, provider, asset_id),
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE
);

-- The shared budget and backoff of a third-party provider. Providers are global, so there is no project here;
-- the limit holds across every worker because Postgres is the only store.
CREATE TABLE feed_state (
    provider             text        PRIMARY KEY CHECK (length(provider) BETWEEN 1 AND 50),
    window_started_at    timestamptz NOT NULL DEFAULT now(),
    requests_in_window   integer     NOT NULL DEFAULT 0 CHECK (requests_in_window >= 0),
    backoff_until        timestamptz,
    consecutive_failures integer     NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    last_status          text        CHECK (length(last_status) <= 100),
    updated_at           timestamptz NOT NULL DEFAULT now()
);
