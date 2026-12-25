-- Lookalike-domain watch: names that resemble a project's root domains. They belong to third parties, so they are
-- kept in their own table and are never assets or scan targets. Off by default.
CREATE TABLE lookalike_watch (
    project_id   bigint      PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    enabled      boolean     NOT NULL DEFAULT false,
    requested_at timestamptz,
    finished_at  timestamptz,
    -- Where the next run starts in the list of generated names: one run looks up only a part of it.
    next_offset  integer     NOT NULL DEFAULT 0 CHECK (next_offset >= 0),
    last_note    text        CHECK (length(last_note) <= 300)
);

-- Only names that were found to exist in DNS.
CREATE TABLE lookalike_domains (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id      bigint      NOT NULL,
    root_asset_id   bigint      NOT NULL,
    domain          text        NOT NULL CHECK (length(domain) BETWEEN 3 AND 253),
    technique       text        NOT NULL CHECK (technique IN ('typo', 'homoglyph', 'idn', 'tld', 'hyphen', 'combo')),
    registered      boolean     NOT NULL,
    has_mail        boolean     NOT NULL,
    has_web         boolean     NOT NULL,
    state           text        NOT NULL DEFAULT 'new'
                    CHECK (state IN ('new', 'watching', 'dismissed', 'reported')),
    first_seen_at   timestamptz NOT NULL DEFAULT now(),
    last_checked_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, domain),
    FOREIGN KEY (project_id, root_asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE
);
