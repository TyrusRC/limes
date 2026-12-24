-- A claim that a finding is fixed: who said so, when, and why they think so. It is a record only; nothing here
-- ever changes findings.status. Only a scan that no longer sees the finding does that
-- (findings.mark_fixed_if_covered and its siblings), so closing still needs proof, never a bare claim.
CREATE TABLE finding_claims (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    finding_id bigint      NOT NULL,
    actor_id   bigint      REFERENCES users (id) ON DELETE SET NULL,
    note       text        NOT NULL CHECK (length(btrim(note)) BETWEEN 1 AND 4000),
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (project_id, finding_id) REFERENCES findings (project_id, id) ON DELETE CASCADE
);
CREATE INDEX finding_claims_finding ON finding_claims (finding_id, created_at DESC);
