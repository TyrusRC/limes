-- Remediation rules: a rule describes findings by definition id pattern, minimum severity, category and asset tag
-- (every criterion that is set must hold). A finding that opens or reopens and matches is added to the rule's
-- current request. Rules only group findings: nothing here changes a finding's status or a request's status.
ALTER TABLE remediation_requests ADD COLUMN priority text NOT NULL DEFAULT 'medium'
    CHECK (priority IN ('low', 'medium', 'high', 'urgent'));

CREATE TABLE remediation_rules (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id         bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name               text        NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 100),
    -- `*` stands for any run of characters; everything else is literal.
    definition_pattern text        CHECK (length(definition_pattern) BETWEEN 1 AND 200),
    min_severity       smallint    CHECK (min_severity BETWEEN 0 AND 4),
    category           text        CHECK (category IN ('website', 'encryption', 'email', 'dns', 'network',
                                                       'vulnerabilities', 'reputation', 'brand', 'leakage')),
    tag_id             bigint,
    priority           text        NOT NULL DEFAULT 'medium' CHECK (priority IN ('low', 'medium', 'high', 'urgent')),
    enabled            boolean     NOT NULL DEFAULT true,
    -- The request this rule is filling. A closed, full or deleted one is replaced at the next match.
    request_id         bigint,
    created_by         bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, name),
    CHECK (num_nonnulls(definition_pattern, min_severity, category, tag_id) >= 1),
    -- Deleting the tag deletes the rule: keeping it with one criterion less would make it match far more.
    FOREIGN KEY (project_id, tag_id) REFERENCES tags (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, request_id) REFERENCES remediation_requests (project_id, id)
        ON DELETE SET NULL (request_id)
);
