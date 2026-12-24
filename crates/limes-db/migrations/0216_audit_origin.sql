-- Where an audited request came from. Both columns are NULL for events written outside a request (worker, CLI).
-- The address is personal data: see "Audit" in docs/security-model.md.
ALTER TABLE audit_events
    ADD COLUMN client_ip inet,
    ADD COLUMN user_agent text CHECK (length(user_agent) <= 300);

-- As in 0111, but the one allowed update compares every other column, so a column added later is covered too.
CREATE OR REPLACE FUNCTION refuse_audit_change() RETURNS trigger AS $$
BEGIN
    -- ON DELETE SET NULL on actor_user_id is the one allowed change: it keeps the event when a user is deleted.
    IF TG_OP = 'UPDATE' AND NEW.actor_user_id IS NULL AND OLD.actor_user_id IS NOT NULL
       AND to_jsonb(NEW) - 'actor_user_id' = to_jsonb(OLD) - 'actor_user_id' THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' AND (OLD.action LIKE 'mcp.%' OR OLD.action LIKE 'api.%')
       AND OLD.at < now() - interval '30 days' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_events is append-only' USING ERRCODE = 'P0001';
END;
$$ LANGUAGE plpgsql;
