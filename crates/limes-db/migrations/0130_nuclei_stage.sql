-- The optional `nuclei` stage runs signed CVE templates against the probed web services after `checks`.
ALTER TABLE scan_jobs DROP CONSTRAINT scan_jobs_stage_check;
ALTER TABLE scan_jobs ADD CONSTRAINT scan_jobs_stage_check
    CHECK (stage IN ('discovery', 'resolve', 'dns', 'ports', 'network', 'nmap_fallback', 'probe', 'checks', 'nuclei',
                     'crawl', 'dast'));
