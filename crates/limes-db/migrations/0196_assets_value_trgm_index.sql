-- no-transaction
-- CONCURRENTLY avoids holding a write-blocking lock on assets, which keeps growing for a project's lifetime. This
-- migration must stay a single statement: sqlx sends the whole file as one query, and Postgres implicitly wraps a
-- multi-statement query in a transaction even when the migration itself opts out of one, which CONCURRENTLY forbids.
CREATE INDEX CONCURRENTLY IF NOT EXISTS assets_value_trgm_idx ON assets USING gin (value gin_trgm_ops);
