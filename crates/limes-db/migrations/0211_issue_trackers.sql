-- GitHub and GitLab issues as alert destinations: one issue per new finding.
ALTER TABLE alert_integrations DROP CONSTRAINT alert_integrations_kind_check;
ALTER TABLE alert_integrations ADD CONSTRAINT alert_integrations_kind_check
    CHECK (kind IN ('webhook', 'slack', 'teams', 'jira', 'email', 'github', 'gitlab'));

-- The issue of a finding in one tracker. The row is written before the request is made, so a retry can look for
-- `ref` in the tracker instead of opening a second issue. `issue_url` is built by Limes, never copied from a reply.
-- The link outlives the integration.
CREATE TABLE finding_issues (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id     bigint      NOT NULL,
    integration_id bigint,
    finding_id     bigint      NOT NULL,
    ref            uuid        NOT NULL DEFAULT gen_random_uuid(),
    issue_url      text        CHECK (length(issue_url) <= 2048),
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (integration_id, finding_id),
    FOREIGN KEY (project_id, integration_id) REFERENCES alert_integrations (project_id, id)
        ON DELETE SET NULL (integration_id),
    FOREIGN KEY (project_id, finding_id) REFERENCES findings (project_id, id) ON DELETE CASCADE
);
CREATE INDEX finding_issues_finding ON finding_issues (project_id, finding_id);

-- Waiting deliveries per integration: counted for the cap below and for spacing out deferred sends.
CREATE INDEX deliveries_backlog ON deliveries (integration_id, id) WHERE status IN ('pending', 'retrying');

-- As in 0051, with two differences for issue trackers: they only get new findings, and the hourly caps do not
-- collapse them into a digest (a digest opens no issue; the worker's cap per integration still paces them). A tracker
-- holds at most 1440 waiting deliveries, a day's worth at 60 an hour; findings beyond that get no issue.
CREATE OR REPLACE FUNCTION enqueue_alert_deliveries() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    matched alert_rules;
    created_id bigint;
    project_recent integer;
    is_tracker boolean;
BEGIN
    INSERT INTO in_app_notifications (project_id, event_id, title, severity)
    SELECT NEW.project_id, NEW.id, NEW.title, NEW.severity
    WHERE EXISTS (SELECT 1 FROM alert_rules r
                  WHERE r.project_id = NEW.project_id AND r.integration_id IS NULL AND alert_rule_matches(r, NEW));

    SELECT count(*) INTO project_recent FROM deliveries d
    JOIN alert_integrations i ON i.id = d.integration_id
    WHERE d.project_id = NEW.project_id AND d.kind = 'event' AND d.created_at > now() - interval '1 hour'
      AND i.kind NOT IN ('github', 'gitlab');

    FOR matched IN
        SELECT DISTINCT ON (r.integration_id) r.* FROM alert_rules r
        WHERE r.project_id = NEW.project_id AND r.integration_id IS NOT NULL
          AND r.digest_mode = 'immediate' AND alert_rule_matches(r, NEW)
        ORDER BY r.integration_id, r.id
    LOOP
        created_id := NULL;
        SELECT i.kind IN ('github', 'gitlab') INTO is_tracker FROM alert_integrations i
        WHERE i.id = matched.integration_id;
        IF is_tracker THEN
            IF NEW.kind <> 'finding.new' OR NEW.finding_id IS NULL THEN
                CONTINUE;
            END IF;
            IF (SELECT count(*) FROM (SELECT 1 FROM deliveries d
                    WHERE d.integration_id = matched.integration_id AND d.status IN ('pending', 'retrying')
                    LIMIT 1440) AS waiting) >= 1440 THEN
                CONTINUE;
            END IF;
        ELSIF project_recent >= alert_project_hourly_cap()
           OR (SELECT count(*) FROM deliveries d WHERE d.rule_id = matched.id AND d.kind = 'event'
                 AND d.created_at > now() - interval '1 hour') >= alert_rule_hourly_cap() THEN
            UPDATE alert_rules SET overflow_pending = true WHERE id = matched.id;
            CONTINUE;
        END IF;
        INSERT INTO deliveries (project_id, integration_id, rule_id, event_id, kind)
        VALUES (NEW.project_id, matched.integration_id, matched.id, NEW.id, 'event')
        ON CONFLICT (event_id, integration_id) DO NOTHING
        RETURNING id INTO created_id;
        IF created_id IS NOT NULL THEN
            IF NOT is_tracker THEN
                project_recent := project_recent + 1;
            END IF;
            INSERT INTO jobs (queue, kind, payload, project_id, max_attempts, dedupe_key)
            VALUES ('io', 'notify.deliver', jsonb_build_object('delivery_id', created_id), NEW.project_id, 3,
                    'notify.deliver:' || created_id);
        END IF;
    END LOOP;
    PERFORM pg_notify('limes_jobs', 'io');
    RETURN NEW;
END
$$;
