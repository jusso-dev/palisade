-- Normalised CPU architecture from signed enrolment facts. Devices enrolled
-- before this migration, or without this optional fact, have no observation.
ALTER TABLE palisade.device
    ADD COLUMN arch text CHECK (char_length(arch) BETWEEN 1 AND 32);
