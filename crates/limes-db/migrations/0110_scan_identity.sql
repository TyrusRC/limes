-- Scan identity (plan section 4.2, invariant 15): the User-Agent and request headers the scanners send for a
-- project. Secret header values are SecretBox ciphertext whose context binds the project and the row id; no API, page
-- or log ever shows more than the name, that a value is set, and (for values of 32+ characters) the last four.

CREATE TABLE scan_identity (
    project_id bigint      PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    user_agent text        CHECK (user_agent IS NULL OR (length(user_agent) BETWEEN 1 AND 300 AND user_agent !~ '[[:cntrl:]]')),
    updated_by bigint      REFERENCES users (id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- A row with a NULL asset_id is a project default; a row with an asset_id is that asset's override, which replaces
-- the project default of the same header name for that asset only.
CREATE TABLE scan_identity_headers (
    id           bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id   bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    asset_id     bigint,
    name         text        NOT NULL CHECK (name ~ '^[A-Za-z0-9-]{1,64}$'),
    is_secret    boolean     NOT NULL,
    plain_value  text        CHECK (length(plain_value) BETWEEN 1 AND 2048 AND plain_value !~ '[[:cntrl:]]'),
    sealed_value bytea       CHECK (octet_length(sealed_value) BETWEEN 1 AND 16384),
    value_last4  text        CHECK (length(value_last4) BETWEEN 1 AND 4),
    updated_by   bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, id),
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE,
    CHECK (
        (is_secret AND sealed_value IS NOT NULL AND plain_value IS NULL)
        OR (NOT is_secret AND plain_value IS NOT NULL AND sealed_value IS NULL AND value_last4 IS NULL)
    )
);

CREATE UNIQUE INDEX scan_identity_headers_name
    ON scan_identity_headers (project_id, coalesce(asset_id, 0), lower(name));
