-- The project search box, and the findings text filter it shares, match several columns with ILIKE '%term%', which
-- a plain btree index cannot speed up. The following migrations add trigram GIN indexes for those; this one enables
-- the extension they need.
CREATE EXTENSION IF NOT EXISTS pg_trgm;
