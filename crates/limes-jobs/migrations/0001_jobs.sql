-- The job queue. project_id and run_id get their foreign keys when the tables they point to exist (M1/M3).
CREATE TABLE jobs (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    queue            text        NOT NULL CHECK (queue IN ('scan', 'io')),
    kind             text        NOT NULL,
    payload          jsonb       NOT NULL DEFAULT '{}',
    project_id       bigint      NOT NULL,
    run_id           bigint,
    priority         smallint    NOT NULL DEFAULT 0,
    run_at           timestamptz NOT NULL DEFAULT now(),
    status           text        NOT NULL DEFAULT 'queued'
                     CHECK (status IN ('queued', 'running', 'done', 'failed', 'cancelled', 'dead')),
    attempts         integer     NOT NULL DEFAULT 0,
    max_attempts     integer     NOT NULL DEFAULT 3 CHECK (max_attempts >= 1),
    lease_until      timestamptz,
    worker_id        text,
    dedupe_key       text,
    cancel_requested boolean     NOT NULL DEFAULT false,
    last_error       text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    finished_at      timestamptz,
    CHECK (status <> 'running' OR (lease_until IS NOT NULL AND worker_id IS NOT NULL))
);

-- Idempotent enqueue: one active job per dedupe key.
CREATE UNIQUE INDEX jobs_dedupe_active ON jobs (dedupe_key)
    WHERE dedupe_key IS NOT NULL AND status IN ('queued', 'running');
CREATE INDEX jobs_claim ON jobs (queue, priority DESC, run_at) WHERE status = 'queued';
CREATE INDEX jobs_run_active ON jobs (run_id) WHERE run_id IS NOT NULL AND status IN ('queued', 'running');
CREATE INDEX jobs_running_by_project ON jobs (queue, project_id) WHERE status = 'running';
CREATE INDEX jobs_lease ON jobs (lease_until) WHERE status = 'running';
