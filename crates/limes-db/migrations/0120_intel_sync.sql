-- When the exploit intelligence of a CVE was last read from the public feeds (CISA KEV, FIRST EPSS).
ALTER TABLE cve_intel ADD COLUMN synced_at timestamptz;
