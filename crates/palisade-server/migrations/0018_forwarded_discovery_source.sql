-- Add the `forwarded` source to `palisade.discovery_source` for syslog/CEF
-- and HTTP forwarded collector ingestion (#73).
ALTER TYPE palisade.discovery_source ADD VALUE IF NOT EXISTS 'forwarded';
