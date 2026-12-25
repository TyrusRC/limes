-- Screenshots of web services. Off unless a project admin turns it on.
ALTER TABLE projects ADD COLUMN screenshots_enabled boolean NOT NULL DEFAULT false;

-- The latest capture of each web service, and when one was last tried. The image was re-encoded by the worker; a
-- failed attempt keeps the earlier image and records a fixed reason.
CREATE TABLE screenshots (
    id           bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id   bigint      NOT NULL,
    asset_id     bigint      NOT NULL,
    -- scheme:port, as the key of the `http` fact.
    service      text        NOT NULL CHECK (length(service) <= 16),
    png          bytea       CHECK (octet_length(png) <= 2097152),
    width        integer     CHECK (width BETWEEN 1 AND 4096),
    height       integer     CHECK (height BETWEEN 1 AND 4096),
    captured_at  timestamptz,
    attempted_at timestamptz NOT NULL DEFAULT now(),
    error        text        CHECK (length(error) <= 200),
    UNIQUE (asset_id, service),
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE,
    CHECK ((png IS NULL) = (captured_at IS NULL) AND (png IS NULL) = (width IS NULL)
           AND (png IS NULL) = (height IS NULL))
);
CREATE INDEX screenshots_project ON screenshots (project_id, asset_id);
