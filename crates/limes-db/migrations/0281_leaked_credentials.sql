-- Leaked credentials: Have I Been Pwned domain search with the project's own API key. Off by default. The records are
-- personal data: only project admins see them and they age out. That API returns no passwords, and there is no column
-- for one.
CREATE TABLE leak_watch (
    project_id     bigint      PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    -- SecretBox ciphertext bound to the project id; never shown again.
    sealed_key     text        CHECK (length(sealed_key) <= 2048),
    enabled        boolean     NOT NULL DEFAULT false,
    -- A record HIBP has not confirmed for this long is deleted.
    retention_days integer     NOT NULL DEFAULT 90 CHECK (retention_days BETWEEN 7 AND 730),
    requested_at   timestamptz,
    finished_at    timestamptz,
    last_status    text        CHECK (length(last_status) <= 500),
    CHECK (NOT enabled OR sealed_key IS NOT NULL)
);

CREATE TABLE leaked_accounts (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id    bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    domain        text        NOT NULL CHECK (length(domain) BETWEEN 3 AND 253),
    -- The part before the @ of an affected address.
    alias         text        NOT NULL CHECK (length(alias) BETWEEN 1 AND 254),
    breach_name   text        NOT NULL CHECK (length(breach_name) BETWEEN 1 AND 100),
    breach_date   date,
    data_classes  text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(data_classes) <= 50),
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, domain, alias, breach_name)
);
CREATE INDEX leaked_accounts_age ON leaked_accounts (last_seen_at);
