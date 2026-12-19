-- Retention (plan section 4.2 and decision 8). The daily `retention.sweep` job deletes expired rows in batches.

-- audit_events stays append-only, with one exception: the per-call records of the MCP and REST API surfaces
-- (`mcp.<tool>`, `api.<operation>`) may be removed once they are at least 30 days old. The sweep uses 90 days; the
-- floor only bounds what a bug or a stolen database login could erase. Access changes, sign-ins, token events and
-- every other action can never be deleted.
CREATE OR REPLACE FUNCTION refuse_audit_change() RETURNS trigger AS $$
BEGIN
    -- ON DELETE SET NULL on actor_user_id is the one allowed change: it keeps the event when a user is deleted.
    IF TG_OP = 'UPDATE' AND NEW.actor_user_id IS NULL AND OLD.actor_user_id IS NOT NULL
       AND (NEW.id, NEW.at, NEW.project_id, NEW.action, NEW.target, NEW.detail)
           IS NOT DISTINCT FROM (OLD.id, OLD.at, OLD.project_id, OLD.action, OLD.target, OLD.detail) THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' AND (OLD.action LIKE 'mcp.%' OR OLD.action LIKE 'api.%')
       AND OLD.at < now() - interval '30 days' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_events is append-only' USING ERRCODE = 'P0001';
END;
$$ LANGUAGE plpgsql;

-- The sweep finds expired rows by time, so each class needs an index on its timestamp.
CREATE INDEX audit_events_calls_at ON audit_events (at) WHERE action LIKE 'mcp.%' OR action LIKE 'api.%';
CREATE INDEX change_events_created_at ON change_events (created_at);
CREATE INDEX command_logs_started_at ON command_logs (started_at);
CREATE INDEX asset_fact_history_valid_to ON asset_fact_history (valid_to);
CREATE INDEX deliveries_sent_at ON deliveries (sent_at) WHERE status = 'sent';
CREATE INDEX report_runs_generated_at ON report_runs (generated_at);
