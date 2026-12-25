-- WAF audit: an opt-in, per-project check that sends a few requests to the project's own web services (two normal
-- ones and one with a harmless, attack-looking query string) and looks whether owned addresses answer for them
-- directly. Off by default.
ALTER TABLE projects
    ADD COLUMN waf_audit_enabled boolean NOT NULL DEFAULT false,
    ADD COLUMN waf_audit_requested_at timestamptz;

-- The newest result for each web service. `origins` lists owned addresses that answered for the host directly.
CREATE TABLE waf_audits (
    project_id bigint      NOT NULL,
    asset_id   bigint      NOT NULL,
    -- scheme:port, as the key of the `http` fact.
    service    text        NOT NULL CHECK (length(service) <= 16),
    outcome    text        NOT NULL CHECK (outcome IN ('blocked', 'not_blocked', 'inconclusive')),
    note       text        NOT NULL CHECK (length(note) <= 200),
    origins    jsonb       NOT NULL DEFAULT '[]',
    -- Of the owned addresses that could have answered, how many were asked.
    origins_checked integer NOT NULL DEFAULT 0,
    origins_total   integer NOT NULL DEFAULT 0,
    checked_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (asset_id, service),
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE
);
CREATE INDEX waf_audits_project ON waf_audits (project_id);
