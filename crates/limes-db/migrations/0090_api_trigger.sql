-- Runs started through the JSON API are recorded as such, apart from those started through MCP.
ALTER TABLE scan_runs DROP CONSTRAINT scan_runs_trigger_check;
ALTER TABLE scan_runs ADD CONSTRAINT scan_runs_trigger_check
    CHECK (trigger IN ('manual', 'cadence', 'event', 'mcp', 'api'));
