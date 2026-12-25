-- Templates with side effects run once per (service, template) until a person resolves the related finding. A row is
-- written before the tool starts and is never part of coverage or closing.
CREATE TABLE gated_template_runs (
    project_id  bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    -- `host:port`.
    service     text        NOT NULL CHECK (length(service) BETWEEN 1 AND 300),
    template_id text        NOT NULL CHECK (length(template_id) BETWEEN 1 AND 200),
    -- No foreign keys: purging a run or a finding must not allow another attempt.
    run_id      bigint      NOT NULL,
    finding_id  bigint,
    -- A person resolved the finding: one more run is allowed.
    released    boolean     NOT NULL DEFAULT false,
    claimed_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, service, template_id)
);
CREATE INDEX gated_template_runs_finding ON gated_template_runs (project_id, finding_id);

-- What a run left out because of that limit, shown on its page.
CREATE TABLE gated_template_skips (
    project_id  bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    run_id      bigint NOT NULL REFERENCES scan_runs (id) ON DELETE CASCADE,
    service     text   NOT NULL,
    template_id text   NOT NULL,
    PRIMARY KEY (run_id, service, template_id)
);
CREATE INDEX gated_template_skips_project ON gated_template_skips (project_id, run_id);
