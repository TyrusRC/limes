-- Tags: short project-scoped labels on assets (for example `production`). A tag name is unique inside its project,
-- and an asset-tag row references both parents through (project_id, id), so the database refuses a link between
-- an asset and a tag of different projects (invariant 22). The count limits are enforced by the repository.
CREATE TABLE tags (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name       text        NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,31}$'),
    created_by bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, id),
    UNIQUE (project_id, name)
);

CREATE TABLE asset_tags (
    project_id bigint      NOT NULL,
    asset_id   bigint      NOT NULL,
    tag_id     bigint      NOT NULL,
    tagged_by  bigint      REFERENCES users (id) ON DELETE SET NULL,
    tagged_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (asset_id, tag_id),
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, tag_id) REFERENCES tags (project_id, id) ON DELETE CASCADE
);
CREATE INDEX asset_tags_tag ON asset_tags (project_id, tag_id);
