-- Page change watch: for each web service of an asset, the accepted baseline of its page (title and body simhash)
-- and what the last successful probe saw. Only a probe that got a 200 page writes here, so a failed or blocked
-- probe changes nothing. Titles come from the scanned server and are untrusted text.
CREATE TABLE page_watch (
    project_id       bigint      NOT NULL,
    asset_id         bigint      NOT NULL,
    -- scheme:port, as the key of the `http` fact.
    service          text        NOT NULL CHECK (length(service) <= 16),
    baseline_title   text        NOT NULL CHECK (length(baseline_title) <= 1000),
    -- The 64 bits of the simhash, read as a signed number.
    baseline_simhash bigint      NOT NULL,
    accepted_at      timestamptz NOT NULL DEFAULT now(),
    accepted_by      bigint      REFERENCES users (id) ON DELETE SET NULL,
    current_title    text        NOT NULL CHECK (length(current_title) <= 1000),
    current_simhash  bigint      NOT NULL,
    current_at       timestamptz NOT NULL DEFAULT now(),
    finding_id       bigint,
    PRIMARY KEY (asset_id, service),
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, finding_id) REFERENCES findings (project_id, id) ON DELETE SET NULL (finding_id)
);
CREATE INDEX page_watch_finding ON page_watch (project_id, finding_id) WHERE finding_id IS NOT NULL;
