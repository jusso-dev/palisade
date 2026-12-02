-- Enrolment lifecycle states, quarantine, duplicate detection, VDI permit_replace
-- and stale-device cleanup metadata (#223).
--
-- Extends existing RLS-protected tables (`palisade.registration_code` and
-- `palisade.device`). Existing row-level security policies and tenant triggers
-- continue to apply unchanged.

ALTER TABLE palisade.registration_code
    ADD COLUMN permit_replace boolean NOT NULL DEFAULT false;

ALTER TABLE palisade.device
    ADD COLUMN quarantined boolean NOT NULL DEFAULT false,
    ADD COLUMN duplicate_suspected boolean NOT NULL DEFAULT false,
    ADD COLUMN smbios_uuid text,
    ADD COLUMN macs text[] NOT NULL DEFAULT '{}',
    ADD COLUMN last_ip text,
    ADD COLUMN cert_expires_at timestamptz,
    ADD COLUMN stale_at timestamptz,
    ADD COLUMN replaced_by uuid,
    ADD CONSTRAINT device_smbios_uuid_length CHECK (
        smbios_uuid IS NULL OR char_length(smbios_uuid) BETWEEN 1 AND 64
    ),
    ADD CONSTRAINT device_last_ip_length CHECK (
        last_ip IS NULL OR char_length(last_ip) BETWEEN 1 AND 64
    ),
    ADD CONSTRAINT device_replaced_by_distinct CHECK (
        replaced_by IS NULL OR replaced_by <> id
    ),
    ADD CONSTRAINT device_replaced_by_fkey FOREIGN KEY (tenant_id, replaced_by)
        REFERENCES palisade.device (tenant_id, id)
        ON DELETE SET NULL (replaced_by);

CREATE INDEX device_revoked_serial_idx
    ON palisade.device (tenant_id, cert_serial)
    WHERE revoked;
