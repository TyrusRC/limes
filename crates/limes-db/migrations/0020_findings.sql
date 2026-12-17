-- Findings: definitions, findings with their lifecycle, sightings, CVE intelligence, waivers, per-category coverage
-- and the stored scores (plan sections 4.2, 4.3 and 4.7). Project-owned children reference their parent through
-- (project_id, id), as in 0010. Definitions and CVE intelligence are global catalogues (no project_id).
CREATE TABLE finding_definitions (
    id               text        PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 200),
    source           text        NOT NULL CHECK (source IN ('check', 'nuclei', 'vigil', 'nmap', 'graph')),
    category         text        NOT NULL
                     CHECK (category IN ('website', 'encryption', 'email', 'dns', 'network', 'vulnerabilities',
                                         'reputation', 'brand', 'leakage')),
    labels           text[]      NOT NULL DEFAULT '{}',
    title            text        NOT NULL CHECK (length(title) BETWEEN 1 AND 300),
    description      text        NOT NULL DEFAULT '' CHECK (length(description) <= 5000),
    why_it_matters   text        NOT NULL DEFAULT '' CHECK (length(why_it_matters) <= 5000),
    remediation      text        NOT NULL DEFAULT '' CHECK (length(remediation) <= 5000),
    default_severity smallint    NOT NULL CHECK (default_severity BETWEEN 0 AND 4),
    scored           boolean     NOT NULL DEFAULT true,
    provisional      boolean     NOT NULL DEFAULT false,
    informational    boolean     NOT NULL DEFAULT false,
    cwe              text[]      NOT NULL DEFAULT '{}',
    cve              text[]      NOT NULL DEFAULT '{}',
    version          integer     NOT NULL DEFAULT 1 CHECK (version >= 1),
    -- Graph combinations are never scored (plan 4.7).
    CHECK (source <> 'graph' OR NOT scored)
);

CREATE TABLE findings (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id     bigint      NOT NULL,
    asset_id       bigint      NOT NULL,
    definition_id  text        NOT NULL REFERENCES finding_definitions (id),
    location       text        NOT NULL CHECK (length(location) <= 2048),
    -- sha256(asset_id || definition_id || location), length-prefixed (limes_core::finding::fingerprint).
    fingerprint    bytea       NOT NULL CHECK (octet_length(fingerprint) = 32),
    severity       smallint    NOT NULL CHECK (severity BETWEEN 0 AND 4),
    confidence     text        NOT NULL CHECK (confidence IN ('verified', 'likely', 'unverified')),
    status         text        NOT NULL DEFAULT 'open'
                   CHECK (status IN ('open', 'fixed', 'waived', 'false_positive', 'regressed')),
    first_seen     timestamptz NOT NULL DEFAULT now(),
    last_seen      timestamptz NOT NULL DEFAULT now(),
    fixed_at       timestamptz,
    reopened_count integer     NOT NULL DEFAULT 0 CHECK (reopened_count >= 0),
    evidence       jsonb       NOT NULL DEFAULT '{}' CHECK (octet_length(evidence::text) <= 65536),
    -- scan_runs does not exist yet, so this is a plain number until that table gets its foreign key.
    last_run_id    bigint,
    UNIQUE (project_id, id),
    UNIQUE (project_id, fingerprint),
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE
);
CREATE INDEX findings_status ON findings (project_id, status, severity DESC);
CREATE INDEX findings_open_definition ON findings (project_id, definition_id) WHERE status IN ('open', 'regressed');
CREATE INDEX findings_open_asset ON findings (asset_id) WHERE status IN ('open', 'regressed');

-- "Found again in run N" and the precision stats. Monthly partitioning and the 180 day purge come with the
-- retention job; the seen_at index serves that purge.
CREATE TABLE finding_sightings (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id    bigint      NOT NULL,
    finding_id    bigint      NOT NULL,
    run_id        bigint      NOT NULL,
    seen_at       timestamptz NOT NULL DEFAULT now(),
    evidence_hash bytea       NOT NULL CHECK (octet_length(evidence_hash) = 32),
    UNIQUE (finding_id, run_id),
    FOREIGN KEY (project_id, finding_id) REFERENCES findings (project_id, id) ON DELETE CASCADE
);
CREATE INDEX finding_sightings_seen_at ON finding_sightings (seen_at);

CREATE TABLE cve_intel (
    cve        text        PRIMARY KEY CHECK (cve ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    cvss       real        CHECK (cvss BETWEEN 0 AND 10),
    epss       real        CHECK (epss BETWEEN 0 AND 1),
    epss_pct   real        CHECK (epss_pct BETWEEN 0 AND 1),
    kev        boolean     NOT NULL DEFAULT false,
    kev_added  date,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- No foreign key to cve_intel: a finding can carry a CVE before the intelligence for it was fetched.
CREATE TABLE finding_cves (
    project_id bigint NOT NULL,
    finding_id bigint NOT NULL,
    cve        text   NOT NULL CHECK (cve ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    PRIMARY KEY (finding_id, cve),
    FOREIGN KEY (project_id, finding_id) REFERENCES findings (project_id, id) ON DELETE CASCADE
);
CREATE INDEX finding_cves_cve ON finding_cves (cve);

-- A finding is "waived" when it is computed as such from the active waivers, so a definition-wide waiver also
-- covers assets added later with no back-fill.
CREATE TABLE waivers (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id    bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    kind          text        NOT NULL CHECK (kind IN ('accepted_risk', 'false_positive')),
    scope         text        NOT NULL
                  CHECK (scope IN ('finding', 'definition_all_assets', 'definition_selected_assets')),
    definition_id text        NOT NULL REFERENCES finding_definitions (id),
    finding_id    bigint,
    justification text        NOT NULL CHECK (length(btrim(justification)) BETWEEN 1 AND 2000),
    requested_by  bigint      REFERENCES users (id) ON DELETE SET NULL,
    approver_id   bigint      REFERENCES users (id) ON DELETE SET NULL,
    approved_at   timestamptz,
    expires_at    timestamptz,
    revoked_at    timestamptz,
    revoked_by    bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, id),
    CHECK ((scope = 'finding') = (finding_id IS NOT NULL)),
    FOREIGN KEY (project_id, finding_id) REFERENCES findings (project_id, id) ON DELETE CASCADE
);
CREATE INDEX waivers_definition ON waivers (project_id, definition_id) WHERE revoked_at IS NULL;

CREATE TABLE waiver_assets (
    project_id bigint NOT NULL,
    waiver_id  bigint NOT NULL,
    asset_id   bigint NOT NULL,
    PRIMARY KEY (waiver_id, asset_id),
    FOREIGN KEY (project_id, waiver_id) REFERENCES waivers (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE
);
CREATE INDEX waiver_assets_asset ON waiver_assets (asset_id);

-- Written when a covering job succeeds; scoring reads only these rows. A missing row means unassessed.
CREATE TABLE asset_category_coverage (
    project_id      bigint      NOT NULL,
    asset_id        bigint      NOT NULL,
    category        text        NOT NULL
                    CHECK (category IN ('website', 'encryption', 'email', 'dns', 'network', 'vulnerabilities',
                                        'reputation', 'brand', 'leakage')),
    status          text        NOT NULL CHECK (status IN ('assessed', 'not_applicable')),
    last_covered_at timestamptz NOT NULL DEFAULT now(),
    job_id          bigint,
    PRIMARY KEY (asset_id, category),
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE
);
CREATE INDEX asset_category_coverage_project ON asset_category_coverage (project_id);

-- The current score of each asset, maintained by ingestion. NULL means "Not assessed".
CREATE TABLE asset_scores (
    project_id        bigint      NOT NULL,
    asset_id          bigint      PRIMARY KEY,
    model_version     text        NOT NULL CHECK (length(model_version) BETWEEN 1 AND 50),
    score             smallint    CHECK (score BETWEEN 0 AND 950),
    raw_score         smallint    CHECK (raw_score BETWEEN 0 AND 950),
    grade             text        CHECK (grade IN ('A', 'B', 'C', 'D', 'F')),
    coverage_permille smallint    NOT NULL CHECK (coverage_permille BETWEEN 0 AND 1000),
    categories        jsonb       NOT NULL DEFAULT '[]',
    updated_at        timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (project_id, asset_id) REFERENCES assets (project_id, id) ON DELETE CASCADE
);
CREATE INDEX asset_scores_project ON asset_scores (project_id, score);

CREATE TABLE score_snapshots (
    project_id        bigint   NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    date              date     NOT NULL,
    model_version     text     NOT NULL CHECK (length(model_version) BETWEEN 1 AND 50),
    score             smallint CHECK (score BETWEEN 0 AND 950),
    raw_score         smallint CHECK (raw_score BETWEEN 0 AND 950),
    grade             text     CHECK (grade IN ('A', 'B', 'C', 'D', 'F')),
    coverage_permille smallint NOT NULL CHECK (coverage_permille BETWEEN 0 AND 1000),
    unscored_assets   integer  NOT NULL CHECK (unscored_assets >= 0),
    open_issues       integer  NOT NULL CHECK (open_issues >= 0),
    categories        jsonb    NOT NULL DEFAULT '[]',
    top_penalties     jsonb    NOT NULL DEFAULT '[]',
    PRIMARY KEY (project_id, date)
);
