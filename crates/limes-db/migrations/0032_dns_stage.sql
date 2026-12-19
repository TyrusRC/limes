-- The `dns` stage looks up TXT, MX, CNAME and NS records through the guarded resolver; it runs no tool.
ALTER TABLE scan_jobs DROP CONSTRAINT scan_jobs_stage_check;
ALTER TABLE scan_jobs ADD CONSTRAINT scan_jobs_stage_check
    CHECK (stage IN ('discovery', 'resolve', 'dns', 'ports', 'probe', 'checks', 'crawl', 'dast'));
