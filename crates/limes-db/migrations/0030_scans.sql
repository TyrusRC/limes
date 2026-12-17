-- Scan runs, their per-stage jobs, the command log of every tool invocation and the worker registry.
-- Project-owned tables carry project_id and reference their parents through (project_id, id), as in 0010.
CREATE TABLE scan_runs (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id    bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    root_asset_id bigint,
    profile       text        NOT NULL DEFAULT 'default' CHECK (length(profile) BETWEEN 1 AND 50),
    mode          text        NOT NULL CHECK (mode IN ('asm', 'full', 'check')),
    status        text        NOT NULL DEFAULT 'queued'
                  CHECK (status IN ('queued', 'running', 'cancelling', 'cancelled', 'succeeded', 'partial', 'failed')),
    initiated_by  bigint      REFERENCES users (id) ON DELETE SET NULL,
    trigger       text        NOT NULL CHECK (trigger IN ('manual', 'cadence', 'event', 'mcp')),
    created_at    timestamptz NOT NULL DEFAULT now(),
    started_at    timestamptz,
    finished_at   timestamptz,
    error         text        CHECK (length(error) <= 500),
    UNIQUE (project_id, id),
    FOREIGN KEY (project_id, root_asset_id) REFERENCES assets (project_id, id) ON DELETE SET NULL (root_asset_id)
);
CREATE INDEX scan_runs_project ON scan_runs (project_id, created_at DESC);
CREATE INDEX scan_runs_in_flight ON scan_runs (root_asset_id) WHERE status IN ('queued', 'running', 'cancelling');

-- The domain view of work; its queue twin is the `jobs` row whose payload names this id.
CREATE TABLE scan_jobs (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id  bigint      NOT NULL,
    run_id      bigint      NOT NULL,
    asset_id    bigint,
    stage       text        NOT NULL
                CHECK (stage IN ('discovery', 'resolve', 'ports', 'probe', 'crawl', 'dast')),
    status      text        NOT NULL DEFAULT 'queued'
                CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    attempt     integer     NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    started_at  timestamptz,
    finished_at timestamptz,
    output_dir  text        CHECK (length(output_dir) <= 4096),
    error       text        CHECK (length(error) <= 500),
    UNIQUE (project_id, id),
    UNIQUE (run_id, stage),
    FOREIGN KEY (project_id, run_id) REFERENCES scan_runs (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE SET NULL (asset_id)
);
CREATE INDEX scan_jobs_run ON scan_jobs (run_id);

-- One row per tool invocation. The argument vector is stored already redacted.
CREATE TABLE command_logs (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id    bigint      NOT NULL,
    scan_job_id   bigint      NOT NULL,
    argv_redacted text[]      NOT NULL,
    exit_code     integer,
    duration_ms   bigint      NOT NULL CHECK (duration_ms >= 0),
    timed_out     boolean     NOT NULL DEFAULT false,
    cancelled     boolean     NOT NULL DEFAULT false,
    tail          text        NOT NULL DEFAULT '' CHECK (octet_length(tail) <= 65536),
    started_at    timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (project_id, scan_job_id) REFERENCES scan_jobs (project_id, id) ON DELETE CASCADE
);
CREATE INDEX command_logs_job ON command_logs (scan_job_id);

-- Workers are not project data. A local worker registers itself at start-up; the token and key columns are for
-- remote workers (post-MVP).
CREATE TABLE workers (
    id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name              text        NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 200),
    kind              text        NOT NULL DEFAULT 'local' CHECK (kind IN ('local', 'remote')),
    queues            text[]      NOT NULL,
    slots             integer     NOT NULL CHECK (slots >= 1),
    version           text        NOT NULL CHECK (length(version) <= 50),
    labels            jsonb       NOT NULL DEFAULT '{}',
    token_public_id   text,
    token_sha256      bytea,
    public_key        bytea,
    last_heartbeat_at timestamptz NOT NULL DEFAULT now(),
    registered_at     timestamptz NOT NULL DEFAULT now(),
    revoked_at        timestamptz
);
