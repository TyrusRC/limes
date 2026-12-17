-- The `checks` stage evaluates the facts the earlier stages stored; it runs no tool.
ALTER TABLE scan_jobs DROP CONSTRAINT scan_jobs_stage_check;
ALTER TABLE scan_jobs ADD CONSTRAINT scan_jobs_stage_check
    CHECK (stage IN ('discovery', 'resolve', 'ports', 'probe', 'checks', 'crawl', 'dast'));
