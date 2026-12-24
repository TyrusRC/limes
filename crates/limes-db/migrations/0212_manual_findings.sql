-- Manual findings: a finding a person records on an asset. Each has a definition of its own (`manual:<uuid>`) that
-- belongs to the project and carries the text the person wrote. No scan may close one; only a person resolves it,
-- with a note.
ALTER TABLE finding_definitions DROP CONSTRAINT finding_definitions_source_check;
ALTER TABLE finding_definitions ADD CONSTRAINT finding_definitions_source_check
    CHECK (source IN ('check', 'nuclei', 'vigil', 'nmap', 'graph', 'groma', 'manual'));

ALTER TABLE finding_definitions
    ADD COLUMN project_id     bigint REFERENCES projects (id) ON DELETE CASCADE,
    ADD COLUMN created_by     bigint REFERENCES users (id) ON DELETE SET NULL,
    ADD COLUMN reference_urls text[] NOT NULL DEFAULT '{}',
    ADD COLUMN created_at     timestamptz NOT NULL DEFAULT now(),
    -- Only a manual definition belongs to a project, and it never counts towards the score.
    ADD CONSTRAINT finding_definitions_manual CHECK (
        (source = 'manual') = (project_id IS NOT NULL) AND (source <> 'manual' OR NOT scored));
CREATE INDEX finding_definitions_project ON finding_definitions (project_id) WHERE project_id IS NOT NULL;

CREATE TABLE finding_resolutions (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint      NOT NULL,
    finding_id bigint      NOT NULL,
    actor_id   bigint      REFERENCES users (id) ON DELETE SET NULL,
    note       text        NOT NULL CHECK (length(btrim(note)) BETWEEN 1 AND 4000),
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (project_id, finding_id) REFERENCES findings (project_id, id) ON DELETE CASCADE
);
CREATE INDEX finding_resolutions_finding ON finding_resolutions (project_id, finding_id);
