-- Unscoped and legacy uploads stay out of group triage.
ALTER TABLE palisade.discovery_import ADD COLUMN group_id uuid,
    ADD FOREIGN KEY (tenant_id, group_id) REFERENCES palisade.computer_group (tenant_id, id);
CREATE INDEX discovery_import_group_idx ON palisade.discovery_import (tenant_id, group_id)
    WHERE group_id IS NOT NULL;
