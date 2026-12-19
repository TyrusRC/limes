-- Alerts, notifications and reports (plan sections 4.2 and 7, invariant 16). Project-owned children reference their
-- parent through (project_id, id), as in 0010, so the database refuses a delivery whose integration or event belongs
-- to another project.

-- Finding events carry the finding they are about; the link is cleared when the finding goes.
ALTER TABLE change_events ADD UNIQUE (project_id, id);
ALTER TABLE change_events ADD COLUMN finding_id bigint;
ALTER TABLE change_events ADD FOREIGN KEY (project_id, finding_id)
    REFERENCES findings (project_id, id) ON DELETE SET NULL (finding_id);

-- Where alerts go. `config` holds only non-secret settings (a webhook URL, a Jira project key, recipients).
-- `secret` is the SecretBox ciphertext (context binds project and integration id); only is_set and the last four
-- characters are ever shown.
CREATE TABLE alert_integrations (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id   bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    kind         text        NOT NULL CHECK (kind IN ('webhook', 'slack', 'jira', 'email')),
    name         text        NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 100),
    config       jsonb       NOT NULL DEFAULT '{}' CHECK (octet_length(config::text) <= 4096),
    secret       bytea       CHECK (octet_length(secret) BETWEEN 1 AND 2048),
    secret_last4 text        CHECK (length(secret_last4) BETWEEN 1 AND 4),
    created_by   bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, id),
    UNIQUE (project_id, name),
    CHECK ((secret IS NULL) = (secret_last4 IS NULL))
);

-- A rule sends matching events to one integration, or to the in-app notifications when integration_id is NULL.
-- An empty event_kinds list means every kind.
CREATE TABLE alert_rules (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id     bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name           text        NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 100),
    min_severity   smallint    NOT NULL DEFAULT 0 CHECK (min_severity BETWEEN 0 AND 4),
    event_kinds    text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(event_kinds) <= 20),
    integration_id bigint,
    enabled        boolean     NOT NULL DEFAULT true,
    digest_mode    text        NOT NULL DEFAULT 'immediate' CHECK (digest_mode IN ('immediate', 'daily')),
    last_digest_at timestamptz NOT NULL DEFAULT now(),
    created_by     bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, id),
    CHECK (integration_id IS NOT NULL OR digest_mode = 'immediate'),
    FOREIGN KEY (project_id, integration_id) REFERENCES alert_integrations (project_id, id) ON DELETE CASCADE
);
CREATE INDEX alert_rules_project ON alert_rules (project_id) WHERE enabled;

CREATE TABLE report_runs (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id   bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    -- The idempotency key with the project: 'day:2026-12-17', 'week:2026-W51', 'month:2026-12'.
    period_key   text        NOT NULL CHECK (length(period_key) BETWEEN 1 AND 40),
    snapshot     jsonb       NOT NULL,
    requested_by bigint      REFERENCES users (id) ON DELETE SET NULL,
    generated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, id),
    UNIQUE (project_id, period_key)
);

CREATE TABLE report_schedules (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id     bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    cadence        text        NOT NULL CHECK (cadence IN ('weekly', 'monthly')),
    enabled        boolean     NOT NULL DEFAULT true,
    -- An email integration that gets a link to each generated report (never an attachment).
    integration_id bigint,
    last_run_at    timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, id),
    UNIQUE (project_id, cadence),
    FOREIGN KEY (project_id, integration_id) REFERENCES alert_integrations (project_id, id)
        ON DELETE SET NULL (integration_id)
);

-- The outbox: one row per event (or digest, test or report link) and integration. The unique key makes enqueueing
-- idempotent; the job queue carries the work, this table carries the state shown to people.
CREATE TABLE deliveries (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id      bigint      NOT NULL,
    integration_id  bigint      NOT NULL,
    rule_id         bigint,
    event_id        bigint,
    report_run_id   bigint,
    kind            text        NOT NULL CHECK (kind IN ('event', 'digest', 'test', 'report')),
    status          text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'retrying', 'sent', 'failed')),
    attempts        integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    -- A short machine code (for example 'http_5xx'); never a URL, header or response body.
    last_error_code text        CHECK (last_error_code ~ '^[a-z0-9_]{1,60}$'),
    digest_from     timestamptz,
    digest_to       timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    sent_at         timestamptz,
    UNIQUE (event_id, integration_id),
    UNIQUE (report_run_id, integration_id),
    CHECK ((kind = 'event') = (event_id IS NOT NULL)),
    CHECK ((kind = 'report') = (report_run_id IS NOT NULL)),
    CHECK ((kind = 'digest') = (digest_from IS NOT NULL AND digest_to IS NOT NULL)),
    FOREIGN KEY (project_id, integration_id) REFERENCES alert_integrations (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, rule_id) REFERENCES alert_rules (project_id, id) ON DELETE SET NULL (rule_id),
    FOREIGN KEY (project_id, event_id) REFERENCES change_events (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, report_run_id) REFERENCES report_runs (project_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX deliveries_digest_window ON deliveries (rule_id, digest_to) WHERE kind = 'digest';
CREATE INDEX deliveries_due ON deliveries (next_attempt_at) WHERE status IN ('pending', 'retrying');
CREATE INDEX deliveries_integration ON deliveries (integration_id, created_at DESC);

-- In-app notifications: one per event that a rule without an integration matched, shared by the project's
-- members; each member's read state is a row in notification_reads.
CREATE TABLE in_app_notifications (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint      NOT NULL,
    event_id   bigint      NOT NULL,
    title      text        NOT NULL CHECK (length(title) <= 300),
    severity   smallint    NOT NULL CHECK (severity BETWEEN 0 AND 4),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, id),
    UNIQUE (event_id),
    FOREIGN KEY (project_id, event_id) REFERENCES change_events (project_id, id) ON DELETE CASCADE
);
CREATE INDEX in_app_notifications_project ON in_app_notifications (project_id, created_at DESC);

CREATE TABLE notification_reads (
    project_id      bigint      NOT NULL,
    notification_id bigint      NOT NULL,
    user_id         bigint      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    read_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (notification_id, user_id),
    FOREIGN KEY (project_id, notification_id) REFERENCES in_app_notifications (project_id, id) ON DELETE CASCADE
);

-- The one definition of "this rule matches this event", shared by the enqueue trigger and the daily digest.
CREATE FUNCTION alert_rule_matches(rule alert_rules, event change_events) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT rule.enabled
       AND rule.project_id = event.project_id
       AND event.severity >= rule.min_severity
       AND (cardinality(rule.event_kinds) = 0 OR event.kind = ANY (rule.event_kinds))
$$;

-- Outbox enqueue in the same transaction as the event: if the event rolls back, nothing was queued.
CREATE FUNCTION enqueue_alert_deliveries() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO in_app_notifications (project_id, event_id, title, severity)
    SELECT NEW.project_id, NEW.id, NEW.title, NEW.severity
    WHERE EXISTS (SELECT 1 FROM alert_rules r
                  WHERE r.project_id = NEW.project_id AND r.integration_id IS NULL AND alert_rule_matches(r, NEW));

    WITH created AS (
        INSERT INTO deliveries (project_id, integration_id, rule_id, event_id, kind)
        SELECT DISTINCT ON (r.integration_id) NEW.project_id, r.integration_id, r.id, NEW.id, 'event'
        FROM alert_rules r
        WHERE r.project_id = NEW.project_id AND r.integration_id IS NOT NULL
          AND r.digest_mode = 'immediate' AND alert_rule_matches(r, NEW)
        ORDER BY r.integration_id, r.id
        ON CONFLICT (event_id, integration_id) DO NOTHING
        RETURNING id, project_id)
    INSERT INTO jobs (queue, kind, payload, project_id, max_attempts, dedupe_key)
    SELECT 'io', 'notify.deliver', jsonb_build_object('delivery_id', id), project_id, 3, 'notify.deliver:' || id
    FROM created;
    PERFORM pg_notify('limes_jobs', 'io');
    RETURN NEW;
END
$$;

CREATE TRIGGER change_events_enqueue_alerts AFTER INSERT ON change_events
    FOR EACH ROW EXECUTE FUNCTION enqueue_alert_deliveries();
