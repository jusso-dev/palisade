-- A clone's own assertion records provenance. The template ID is linked
-- only after matching the enrolled device's tenant and group.
ALTER TABLE palisade.device
    ADD COLUMN vdi_clone boolean NOT NULL DEFAULT false,
    ADD COLUMN template_id uuid,
    ADD CHECK (template_id IS NULL OR (vdi_clone AND template_id <> id)),
    ADD FOREIGN KEY (tenant_id, template_id) REFERENCES palisade.device (tenant_id, id)
        ON DELETE SET NULL (template_id);
