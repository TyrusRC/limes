-- Internal zones: private networks that only a remote worker enrolled for the zone may scan.

-- Work for remote workers. The workers of the instance never claim from this queue.
ALTER TABLE jobs DROP CONSTRAINT jobs_queue_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_queue_check CHECK (queue IN ('scan', 'io', 'remote'));

CREATE TABLE internal_zones (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id  bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name        text        NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
    created_by  bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    disabled_at timestamptz,
    UNIQUE (project_id, id),
    UNIQUE (project_id, name)
);

-- An asset of a zone is a private address or network. It is never authorised for the ordinary (public) scans: its
-- approval is a row of `zone_networks`, which only the gate for remote workers reads.
ALTER TABLE assets ADD COLUMN zone_id bigint;
ALTER TABLE assets ADD CONSTRAINT assets_zone_fkey
    FOREIGN KEY (project_id, zone_id) REFERENCES internal_zones (project_id, id) ON DELETE CASCADE;
ALTER TABLE assets ADD CONSTRAINT assets_zone_check
    CHECK (zone_id IS NULL OR (kind IN ('ip', 'cidr') AND NOT active_authorized));
CREATE INDEX assets_zone ON assets (zone_id) WHERE zone_id IS NOT NULL;

-- A project admin's approval to scan a network of a zone. It ends by itself.
CREATE TABLE zone_networks (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id  bigint      NOT NULL,
    zone_id     bigint      NOT NULL,
    asset_id    bigint      NOT NULL,
    approved_by bigint      REFERENCES users (id) ON DELETE SET NULL,
    approved_at timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    revoked_at  timestamptz,
    FOREIGN KEY (project_id, zone_id) REFERENCES internal_zones (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX zone_networks_active ON zone_networks (asset_id) WHERE revoked_at IS NULL;
CREATE INDEX zone_networks_zone ON zone_networks (zone_id);

-- A remote worker serves one zone. It works only after a global administrator approved it.
ALTER TABLE workers ADD COLUMN zone_id bigint REFERENCES internal_zones (id) ON DELETE CASCADE;
ALTER TABLE workers ADD COLUMN label text CHECK (length(label) BETWEEN 1 AND 80);
ALTER TABLE workers ADD COLUMN approved_at timestamptz;
ALTER TABLE workers ADD COLUMN approved_by bigint REFERENCES users (id) ON DELETE SET NULL;
ALTER TABLE workers ADD CONSTRAINT workers_remote_check
    CHECK (kind = 'local' OR (zone_id IS NOT NULL AND label IS NOT NULL AND token_public_id IS NOT NULL
                              AND octet_length(token_sha256) = 32));
CREATE UNIQUE INDEX workers_token ON workers (token_public_id) WHERE token_public_id IS NOT NULL;

-- One-time tokens that turn a machine into a remote worker of the zone. Only the hash is kept.
CREATE TABLE worker_enrolments (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    zone_id    bigint      NOT NULL REFERENCES internal_zones (id) ON DELETE CASCADE,
    public_id  text        NOT NULL UNIQUE,
    sha256     bytea       NOT NULL CHECK (octet_length(sha256) = 32),
    label      text        NOT NULL CHECK (length(label) BETWEEN 1 AND 80),
    created_by bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at    timestamptz,
    -- When a refused use was last written to the audit log.
    refused_at timestamptz
);

-- What a remote worker was asked to do in one attempt of a job. Its results are judged against this row and never
-- against anything the worker says about its own order.
CREATE TABLE remote_executions (
    job_id        bigint           NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
    attempt       integer          NOT NULL,
    worker_id     bigint           NOT NULL REFERENCES workers (id) ON DELETE CASCADE,
    addresses     text[]           NOT NULL,
    ports         text             NOT NULL,
    started_epoch double precision NOT NULL,
    created_at    timestamptz      NOT NULL DEFAULT now(),
    -- How often the worker began to send a result.
    report_starts integer          NOT NULL DEFAULT 0,
    -- Set by the first result; a second one is refused.
    reported_at   timestamptz,
    PRIMARY KEY (job_id, attempt)
);
