-- Vendors: third parties the organisation does not own, watched from outside by passive means only. They are a
-- separate class of record. Nothing here references `assets`, so no scan, run or scope decision can start from one;
-- the scope gate also treats every vendor domain as excluded (limes_db::scope_rules::active_rules).
CREATE TABLE vendor_settings (
    project_id     bigint  PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    checks_enabled boolean NOT NULL DEFAULT false
);

CREATE TABLE vendors (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id    bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name          text        NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    owner         text        NOT NULL DEFAULT '' CHECK (length(owner) <= 100),
    tier          text        NOT NULL CHECK (tier IN ('critical', 'high', 'medium', 'low')),
    services      text        NOT NULL DEFAULT '' CHECK (length(services) <= 1000),
    notes         text        NOT NULL DEFAULT '' CHECK (length(notes) <= 4000),
    next_check_at timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, id)
);
CREATE UNIQUE INDEX vendors_name ON vendors (project_id, lower(name));

CREATE TABLE vendor_domains (
    project_id bigint NOT NULL,
    vendor_id  bigint NOT NULL,
    domain     text   NOT NULL CHECK (length(domain) BETWEEN 3 AND 253),
    -- The last value read for each signal, what was found in it, and the certificate transparency cursor.
    state      jsonb  NOT NULL DEFAULT '{}',
    PRIMARY KEY (project_id, domain),
    FOREIGN KEY (project_id, vendor_id) REFERENCES vendors (project_id, id) ON DELETE CASCADE
);
CREATE INDEX vendor_domains_vendor ON vendor_domains (project_id, vendor_id);

CREATE TABLE vendor_checks (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id   bigint      NOT NULL,
    vendor_id    bigint      NOT NULL,
    domain       text        NOT NULL,
    checked_at   timestamptz NOT NULL DEFAULT now(),
    score        smallint    CHECK (score BETWEEN 0 AND 100),
    signals_read text[]      NOT NULL,
    observation  jsonb       NOT NULL,
    findings     jsonb       NOT NULL,
    FOREIGN KEY (project_id, vendor_id) REFERENCES vendors (project_id, id) ON DELETE CASCADE
);
CREATE INDEX vendor_checks_latest ON vendor_checks (project_id, vendor_id, domain, id DESC);

CREATE TABLE vendor_questionnaires (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id   bigint      NOT NULL,
    vendor_id    bigint      NOT NULL,
    reviewer     text        NOT NULL DEFAULT '' CHECK (length(reviewer) <= 100),
    due_on       date,
    completed_at timestamptz,
    -- {question key: {"answer": text, "evidence": url}}
    answers      jsonb       NOT NULL DEFAULT '{}' CHECK (octet_length(answers::text) <= 200000),
    created_at   timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (project_id, vendor_id) REFERENCES vendors (project_id, id) ON DELETE CASCADE
);
CREATE INDEX vendor_questionnaires_vendor ON vendor_questionnaires (project_id, vendor_id);

-- When each domain was last looked at, by any project: one visit a day at most, also after a vendor is deleted and
-- added again.
CREATE TABLE vendor_domain_visits (
    domain     text        PRIMARY KEY,
    visited_at timestamptz NOT NULL
);
