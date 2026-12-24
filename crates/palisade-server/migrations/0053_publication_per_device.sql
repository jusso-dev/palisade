-- Devices of one group that need the same bundle at the same moment get the same bytes, so one row
-- per bundle is not enough: each needs its own, or removing one device takes it from the others.
ALTER TABLE palisade.console_publication DROP CONSTRAINT console_publication_pkey;
ALTER TABLE palisade.console_publication
    ADD CONSTRAINT console_publication_key UNIQUE NULLS NOT DISTINCT (tenant_id, bundle_hash, device_id);
