-- SIEM export: one instance-wide destination for audit events and finding lifecycle events. Off until a global
-- administrator saves a row here. `secret` is SecretBox ciphertext.
CREATE TABLE siem_export (
    id              boolean     PRIMARY KEY DEFAULT true CHECK (id),
    kind            text        NOT NULL CHECK (kind IN ('hec', 'sentinel')),
    config          jsonb       NOT NULL CHECK (octet_length(config::text) <= 4096),
    secret          bytea       NOT NULL CHECK (octet_length(secret) BETWEEN 1 AND 4096),
    failures        integer     NOT NULL DEFAULT 0 CHECK (failures >= 0),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_sent_at    timestamptz,
    last_error_code text        CHECK (last_error_code ~ '^[a-z0-9_]{1,60}$'),
    -- Rows per request: halved while the receiver answers 400 or 413, to find the row it will not take.
    batch_size      integer     NOT NULL DEFAULT 200 CHECK (batch_size BETWEEN 1 AND 200),
    -- Events given up on: refused by the receiver, or over the queue's row or age limit.
    rejected        bigint      NOT NULL DEFAULT 0 CHECK (rejected >= 0),
    dropped         bigint      NOT NULL DEFAULT 0 CHECK (dropped >= 0)
);

-- What still has to be sent. A queue, not a cursor over the source ids: a transaction that commits late adds its
-- rows late and nothing is skipped. The event is rendered when it is queued, so it survives the deletion of its
-- source and a retry sends the same bytes. A row is removed when the receiver accepted it, or counted in
-- `siem_export` as rejected or dropped.
CREATE TABLE siem_outbox (
    id        bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event     jsonb       NOT NULL,
    queued_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX siem_outbox_queued_at ON siem_outbox (queued_at);

-- The JSON of an audit event. `event_id` never changes for a row. `detail` is not read, and the name typed in a
-- failed sign-in is only shown when it is a user's, because people type passwords there.
CREATE FUNCTION siem_audit_event(e audit_events) RETURNS jsonb
LANGUAGE sql STABLE AS $$
    SELECT jsonb_build_object(
        'event_id', 'limes-audit-' || e.id, 'event_type', 'audit', 'action', e.action,
        'time', to_char(e.at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        'project', (SELECT slug FROM projects WHERE id = e.project_id),
        'actor', (SELECT username::text FROM users WHERE id = e.actor_user_id),
        'actor_user_id', e.actor_user_id,
        'target', CASE WHEN e.action = 'login_failure'
                            AND NOT EXISTS (SELECT 1 FROM users WHERE username = e.target::citext)
                       THEN '(not a known user)' ELSE e.target END)
$$;

CREATE FUNCTION enqueue_siem_audit_event() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM siem_export) THEN
        INSERT INTO siem_outbox (event) VALUES (siem_audit_event(NEW));
    END IF;
    RETURN NEW;
END
$$;

-- A finding's location and evidence are never read: URLs can hold tokens.
CREATE FUNCTION enqueue_siem_finding_event() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM siem_export) THEN
        INSERT INTO siem_outbox (event) VALUES (jsonb_build_object(
            'event_id', 'limes-finding-' || NEW.id, 'event_type', 'finding', 'action', NEW.kind,
            'time', to_char(NEW.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
            'project', (SELECT slug FROM projects WHERE id = NEW.project_id),
            'finding_id', NEW.finding_id, 'asset_id', NEW.asset_id,
            'asset', (SELECT value FROM assets WHERE project_id = NEW.project_id AND id = NEW.asset_id),
            'definition_id', (SELECT definition_id FROM findings
                              WHERE project_id = NEW.project_id AND id = NEW.finding_id),
            'finding_title', NEW.title,
            'status', (SELECT status FROM findings WHERE project_id = NEW.project_id AND id = NEW.finding_id),
            'severity', (ARRAY['info', 'low', 'medium', 'high', 'critical'])[NEW.severity + 1]));
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER audit_events_enqueue_siem AFTER INSERT ON audit_events
    FOR EACH ROW EXECUTE FUNCTION enqueue_siem_audit_event();
CREATE TRIGGER change_events_enqueue_siem AFTER INSERT ON change_events
    FOR EACH ROW WHEN (NEW.kind LIKE 'finding.%') EXECUTE FUNCTION enqueue_siem_finding_event();
