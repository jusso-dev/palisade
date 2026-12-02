-- Record whether an offline scan producer reported incomplete coverage
-- separately from server-side import truncation.
ALTER TABLE palisade.discovery_import
    ADD COLUMN partial boolean NOT NULL DEFAULT false;
