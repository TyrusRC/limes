-- Tags that a scan derives from an asset's facts. They are recomputed after each scan, so they are kept apart from
-- the tags a person put there, which a scan never changes.
ALTER TABLE asset_tags ADD COLUMN auto boolean NOT NULL DEFAULT false;
