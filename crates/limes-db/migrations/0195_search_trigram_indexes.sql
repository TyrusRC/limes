-- The project search box, and the findings text filter it shares, match these columns with ILIKE '%term%', which a
-- plain btree index cannot speed up. Trigram GIN indexes let Postgres use an index scan for those instead of a
-- sequential scan over the whole project.
CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE INDEX assets_value_trgm_idx ON assets USING gin (value gin_trgm_ops);
CREATE INDEX finding_definitions_title_trgm_idx ON finding_definitions USING gin (title gin_trgm_ops);
CREATE INDEX findings_location_trgm_idx ON findings USING gin (location gin_trgm_ops);
CREATE INDEX remediation_requests_title_trgm_idx ON remediation_requests USING gin (title gin_trgm_ops);
CREATE INDEX remediation_requests_owner_name_trgm_idx ON remediation_requests USING gin (owner_name gin_trgm_ops);
