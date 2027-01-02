-- Persist agent-reported directory metadata (domain, hardware serial) and
-- operator-managed directory attributes (OU, tags) on palisade.device so
-- fleet inventory and console views reflect live endpoint metadata across restarts.
ALTER TABLE palisade.device
    ADD COLUMN domain text,
    ADD COLUMN hardware_serial text,
    ADD COLUMN ou text NOT NULL DEFAULT '',
    ADD COLUMN tags text[] NOT NULL DEFAULT '{}';
