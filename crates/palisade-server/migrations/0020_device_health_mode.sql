-- Existing agents and earlier check-ins may have no mode evidence.
ALTER TABLE palisade.device_health ADD COLUMN mode jsonb
    CHECK (jsonb_typeof(mode) = 'object');
