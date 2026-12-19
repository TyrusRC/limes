-- Alert hardening: delivery caps with overflow digests, digests tracked per event (never by a time window, so an
-- event that commits late is still picked up), and a secret whose tail is optional.

-- A secret may exist without a shown tail (Slack and Jira secrets never show one).
DO $$
DECLARE constraint_name text;
BEGIN
    SELECT conname INTO constraint_name FROM pg_constraint
    WHERE conrelid = 'alert_integrations'::regclass AND contype = 'c'
      AND pg_get_constraintdef(oid) LIKE '%secret_last4 IS NULL%';
    IF constraint_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE alert_integrations DROP CONSTRAINT %I', constraint_name);
    END IF;
END $$;
ALTER TABLE alert_integrations ADD CHECK (secret_last4 IS NULL OR secret IS NOT NULL);

-- Events at or below start_event_id predate the rule and are never digested for it.
ALTER TABLE alert_rules ADD COLUMN start_event_id bigint NOT NULL DEFAULT 0;
-- Set by the enqueue trigger when a cap collapsed events; the digest tick turns them into one message.
ALTER TABLE alert_rules ADD COLUMN overflow_pending boolean NOT NULL DEFAULT false;

-- The events a digest delivery stands for. An event appears at most once per rule, so a digest never repeats one
-- and never misses one: the set is "matching, not yet digested, not already sent on its own".
CREATE TABLE alert_rule_digested (
    project_id  bigint NOT NULL,
    rule_id     bigint NOT NULL,
    event_id    bigint NOT NULL,
    delivery_id bigint NOT NULL REFERENCES deliveries (id) ON DELETE CASCADE,
    PRIMARY KEY (rule_id, event_id),
    FOREIGN KEY (project_id, rule_id) REFERENCES alert_rules (project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, event_id) REFERENCES change_events (project_id, id) ON DELETE CASCADE
);
CREATE INDEX alert_rule_digested_delivery ON alert_rule_digested (delivery_id);
CREATE INDEX deliveries_rule_recent ON deliveries (rule_id, created_at DESC) WHERE kind = 'event';
CREATE INDEX deliveries_project_recent ON deliveries (project_id, created_at DESC) WHERE kind = 'event';

-- Caps per hour, named so they are changed in one place.
CREATE FUNCTION alert_rule_hourly_cap() RETURNS integer LANGUAGE sql IMMUTABLE AS 'SELECT 30';
CREATE FUNCTION alert_project_hourly_cap() RETURNS integer LANGUAGE sql IMMUTABLE AS 'SELECT 200';

CREATE OR REPLACE FUNCTION enqueue_alert_deliveries() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    matched alert_rules;
    created_id bigint;
    project_recent integer;
BEGIN
    INSERT INTO in_app_notifications (project_id, event_id, title, severity)
    SELECT NEW.project_id, NEW.id, NEW.title, NEW.severity
    WHERE EXISTS (SELECT 1 FROM alert_rules r
                  WHERE r.project_id = NEW.project_id AND r.integration_id IS NULL AND alert_rule_matches(r, NEW));

    SELECT count(*) INTO project_recent FROM deliveries
    WHERE project_id = NEW.project_id AND kind = 'event' AND created_at > now() - interval '1 hour';

    FOR matched IN
        SELECT DISTINCT ON (r.integration_id) r.* FROM alert_rules r
        WHERE r.project_id = NEW.project_id AND r.integration_id IS NOT NULL
          AND r.digest_mode = 'immediate' AND alert_rule_matches(r, NEW)
        ORDER BY r.integration_id, r.id
    LOOP
        created_id := NULL;
        IF project_recent >= alert_project_hourly_cap()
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
            project_recent := project_recent + 1;
            INSERT INTO jobs (queue, kind, payload, project_id, max_attempts, dedupe_key)
            VALUES ('io', 'notify.deliver', jsonb_build_object('delivery_id', created_id), NEW.project_id, 3,
                    'notify.deliver:' || created_id);
        END IF;
    END LOOP;
    PERFORM pg_notify('limes_jobs', 'io');
    RETURN NEW;
END
$$;
