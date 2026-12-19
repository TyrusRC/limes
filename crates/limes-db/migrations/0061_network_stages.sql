-- The `ports` stage (naabu) became `network` (groma), and `nmap_fallback` identifies services groma could not. Rows
-- written by the old stage keep the `ports` value, so it stays allowed.
ALTER TABLE scan_jobs DROP CONSTRAINT scan_jobs_stage_check;
ALTER TABLE scan_jobs ADD CONSTRAINT scan_jobs_stage_check
    CHECK (stage IN ('discovery', 'resolve', 'dns', 'ports', 'network', 'nmap_fallback', 'probe', 'checks', 'crawl',
                     'dast'));
