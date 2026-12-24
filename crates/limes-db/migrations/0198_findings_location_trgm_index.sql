-- no-transaction
-- See 0196_assets_value_trgm_index.sql for why this is CONCURRENTLY and its own migration file.
CREATE INDEX CONCURRENTLY IF NOT EXISTS findings_location_trgm_idx ON findings USING gin (location gin_trgm_ops);
