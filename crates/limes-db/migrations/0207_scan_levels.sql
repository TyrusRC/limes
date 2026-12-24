-- How much a run looks for, and what a root's own cadence scans ask for. 'standard' is what every run did before.
-- The lists only narrow a custom level; empty means all. The timeout is for one batch of services of a maximum or
-- custom run; NULL is the worker's default.
ALTER TABLE scan_runs
    ADD COLUMN scan_level text NOT NULL DEFAULT 'standard'
        CHECK (scan_level IN ('light', 'standard', 'maximum', 'custom')),
    ADD COLUMN scan_protocols text[] NOT NULL DEFAULT '{}',
    ADD COLUMN scan_tags text[] NOT NULL DEFAULT '{}',
    ADD COLUMN scan_severities text[] NOT NULL DEFAULT '{}',
    ADD COLUMN scan_timeout_hours smallint CHECK (scan_timeout_hours BETWEEN 1 AND 24);

ALTER TABLE assets
    ADD COLUMN scheduled_level text NOT NULL DEFAULT 'standard'
        CHECK (scheduled_level IN ('light', 'standard', 'maximum', 'custom')),
    ADD COLUMN scheduled_protocols text[] NOT NULL DEFAULT '{}',
    ADD COLUMN scheduled_tags text[] NOT NULL DEFAULT '{}',
    ADD COLUMN scheduled_severities text[] NOT NULL DEFAULT '{}',
    ADD COLUMN scheduled_timeout_hours smallint CHECK (scheduled_timeout_hours BETWEEN 1 AND 24);
