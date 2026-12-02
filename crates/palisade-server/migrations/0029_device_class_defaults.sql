-- Keep the strict aggregate mode document readable by earlier server processes.
-- A legacy writer advances received_us without touching these columns.
ALTER TABLE palisade.device_health
    ADD COLUMN class_defaults jsonb CHECK (jsonb_typeof(class_defaults) = 'object'),
    ADD COLUMN class_received_us bigint,
    ADD CHECK ((class_defaults IS NULL) = (class_received_us IS NULL));
