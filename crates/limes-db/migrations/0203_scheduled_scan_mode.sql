-- The run mode a root's own cadence scans use (plan 5.1/5.6 extension: schedules choose a mode, not just a tier).
-- Automatic scans default to 'asm' (unchanged behaviour); a root may opt into 'full' or 'check' cadence runs.
ALTER TABLE assets ADD COLUMN scheduled_mode text NOT NULL DEFAULT 'asm'
    CHECK (scheduled_mode IN ('asm', 'full', 'check'));
