-- Azure DevOps work items as a third issue tracker.
ALTER TABLE alert_integrations DROP CONSTRAINT alert_integrations_kind_check;
ALTER TABLE alert_integrations ADD CONSTRAINT alert_integrations_kind_check
    CHECK (kind IN ('webhook', 'slack', 'teams', 'jira', 'email', 'github', 'gitlab', 'azure_devops'));

-- As in 0211, with Azure DevOps among the trackers.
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
      AND i.kind NOT IN ('github', 'gitlab', 'azure_devops');

    FOR matched IN
        SELECT DISTINCT ON (r.integration_id) r.* FROM alert_rules r
        WHERE r.project_id = NEW.project_id AND r.integration_id IS NOT NULL
          AND r.digest_mode = 'immediate' AND alert_rule_matches(r, NEW)
        ORDER BY r.integration_id, r.id
    LOOP
        created_id := NULL;
        SELECT i.kind IN ('github', 'gitlab', 'azure_devops') INTO is_tracker FROM alert_integrations i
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
