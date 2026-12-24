-- no-transaction
-- See 0196_assets_value_trgm_index.sql for why this is CONCURRENTLY and its own migration file.
CREATE INDEX CONCURRENTLY IF NOT EXISTS remediation_requests_title_trgm_idx
    ON remediation_requests USING gin (title gin_trgm_ops);
