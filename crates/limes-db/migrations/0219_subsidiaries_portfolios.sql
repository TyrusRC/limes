-- Subsidiaries: named units of a project, assigned to root domains and networks. What lies under a root belongs to
-- its unit; that is computed by `subsidiary_members`, never copied onto the assets below.
CREATE TABLE subsidiaries (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name       text        NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, id)
);
CREATE UNIQUE INDEX subsidiaries_name ON subsidiaries (project_id, lower(name));

ALTER TABLE assets ADD COLUMN subsidiary_id bigint;
ALTER TABLE assets ADD CONSTRAINT assets_subsidiary FOREIGN KEY (project_id, subsidiary_id)
    REFERENCES subsidiaries (project_id, id) ON DELETE SET NULL (subsidiary_id);
ALTER TABLE assets ADD CONSTRAINT assets_subsidiary_on_roots
    CHECK (subsidiary_id IS NULL OR kind IN ('root_domain', 'cidr'));

-- Every asset of the project that belongs to a unit, each in one unit only: when assigned roots are nested, the
-- closest one wins (the longest domain, the narrowest network). What counts as "under" is `target_members`.
CREATE FUNCTION subsidiary_members(project bigint) RETURNS TABLE (subsidiary_id bigint, asset_id bigint)
LANGUAGE sql STABLE AS $$
    SELECT DISTINCT ON (m.asset_id) t.subsidiary_id, m.asset_id
    FROM target_members(project) m
    JOIN assets t ON t.project_id = project AND t.id = m.target_id
    WHERE t.subsidiary_id IS NOT NULL
    ORDER BY m.asset_id, CASE WHEN t.kind = 'cidr' THEN masklen(t.value::inet) ELSE length(t.value) END DESC
$$;

-- Portfolios: named groups of projects, managed by global administrators. Who sees which member is decided on every
-- read from project membership.
CREATE TABLE portfolios (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name       text        NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX portfolios_name ON portfolios (lower(name));

CREATE TABLE portfolio_projects (
    portfolio_id bigint NOT NULL REFERENCES portfolios (id) ON DELETE CASCADE,
    project_id   bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    PRIMARY KEY (portfolio_id, project_id)
);
CREATE INDEX portfolio_projects_project ON portfolio_projects (project_id);
