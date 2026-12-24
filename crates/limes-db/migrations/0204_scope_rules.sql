-- OASM backlog #10: scope exclusion rules, enforced by the scope gate (limes-pipeline scope::authorise) at every
-- stage, ahead of and in addition to the tier/authorization check, for a hostname or an address range that must
-- never be in scope even when an owned root or DNS answer would otherwise put it there.

CREATE TABLE scope_rules (
    id         bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    match_kind text        NOT NULL CHECK (match_kind IN ('hostname', 'cidr')),
    pattern    text        NOT NULL CHECK (length(pattern) BETWEEN 1 AND 253 AND pattern !~ '[[:cntrl:]]'),
    reason     text        CHECK (reason IS NULL OR (length(reason) BETWEEN 1 AND 500 AND reason !~ '[[:cntrl:]]')),
    added_by   bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX scope_rules_pattern ON scope_rules (project_id, match_kind, lower(pattern));
CREATE INDEX scope_rules_project ON scope_rules (project_id, id);
