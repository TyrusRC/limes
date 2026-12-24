-- no-transaction
-- See 0196_assets_value_trgm_index.sql for why this is CONCURRENTLY and its own migration file.
CREATE INDEX CONCURRENTLY IF NOT EXISTS finding_definitions_title_trgm_idx
    ON finding_definitions USING gin (title gin_trgm_ops);
