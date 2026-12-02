-- Template seeding and direct reporting used to write indistinguishable rows.
-- Trust pre-migration paths only where template inheritance was impossible.
ALTER TABLE palisade.device_inventory_file ADD COLUMN directly_reported boolean NOT NULL DEFAULT true;
-- Old rows receive the constant metadata default without rewriting the table.
-- Inserts from template seeding omit this column and must start unconfirmed.
ALTER TABLE palisade.device_inventory_file ALTER COLUMN directly_reported SET DEFAULT false;

-- Continuous presence survives alias changes and replacement generations.
CREATE TABLE palisade.propagation_presence (
    tenant_id uuid NOT NULL, device_id uuid NOT NULL, sha256 bytea NOT NULL,
    -- A legacy live path has a last observation but no proven first sighting.
    since_micros bigint,
    PRIMARY KEY (tenant_id, device_id, sha256),
    FOREIGN KEY (tenant_id, device_id) REFERENCES palisade.device (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX propagation_digest ON palisade.propagation_presence (tenant_id, sha256, since_micros, device_id);

-- Remember the original cohort when verified identity arrives after inventory.
CREATE TABLE palisade.propagation_pending (
    tenant_id uuid NOT NULL, group_id uuid NOT NULL, sha256 bytea NOT NULL, cohort uuid[] NOT NULL,
    PRIMARY KEY (tenant_id, sha256, group_id),
    FOREIGN KEY (tenant_id, group_id) REFERENCES palisade.computer_group (tenant_id, id) ON DELETE CASCADE
);

-- A delayed identity cannot resurrect a cohort broken by a reassignment.
CREATE FUNCTION palisade.propagation_member_left() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM palisade.propagation_pending
    WHERE tenant_id=OLD.tenant_id AND group_id=OLD.group_id AND OLD.id=ANY(cohort);
    RETURN NULL;
END;
$$;
CREATE TRIGGER propagation_membership_update AFTER UPDATE OF group_id, revoked ON palisade.device
    FOR EACH ROW WHEN (OLD.group_id <> NEW.group_id OR (NEW.revoked AND NOT OLD.revoked))
    EXECUTE FUNCTION palisade.propagation_member_left();
CREATE TRIGGER propagation_membership_delete AFTER DELETE ON palisade.device
    FOR EACH ROW EXECUTE FUNCTION palisade.propagation_member_left();

CREATE TABLE palisade.propagation_alert (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id), group_id uuid NOT NULL, alert jsonb NOT NULL
);
CREATE INDEX propagation_alert_tenant ON palisade.propagation_alert (tenant_id, id DESC);
CREATE INDEX propagation_alert_group ON palisade.propagation_alert (tenant_id, group_id, id DESC);

ALTER TABLE palisade.propagation_presence ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.propagation_presence FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.propagation_presence
    USING (tenant_id = ANY (palisade.current_tenant_ids())) WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
ALTER TABLE palisade.propagation_pending ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.propagation_pending FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.propagation_pending
    USING (tenant_id = ANY (palisade.current_tenant_ids())) WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
ALTER TABLE palisade.propagation_alert ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.propagation_alert FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.propagation_alert
    USING (tenant_id = ANY (palisade.current_tenant_ids())) WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.propagation_presence, palisade.propagation_pending TO palisade_runtime;
GRANT SELECT, INSERT ON palisade.propagation_alert TO palisade_runtime;

-- During upgrades these tables may not yet have planner statistics.
SET LOCAL enable_nestloop = off;
CREATE POLICY propagation_migration_list ON palisade.tenant FOR SELECT TO CURRENT_USER USING (true);
DO $$
DECLARE t uuid;
BEGIN
    FOR t IN SELECT id FROM palisade.tenant LOOP
        PERFORM set_config('palisade.tenant_ids', ARRAY[t]::text, true);
        UPDATE palisade.device_inventory_file f SET directly_reported = false
        WHERE f.tenant_id=t AND (f.observed_at > now() OR NOT EXISTS (
            SELECT FROM palisade.device d WHERE d.tenant_id=t AND d.id=f.device_id
              AND NOT d.vdi_clone AND d.template_id IS NULL));
        INSERT INTO palisade.propagation_presence
        SELECT DISTINCT t, f.device_id, f.sha256, NULL::bigint
        FROM palisade.device_inventory_file f JOIN palisade.device_inventory_state s
          ON (f.tenant_id,f.device_id,f.generation)=(s.tenant_id,s.device_id,s.active_generation)
        WHERE f.tenant_id=t AND s.complete AND f.removed_at IS NULL AND f.directly_reported;
    END LOOP;
    PERFORM set_config('palisade.tenant_ids', '{}', true);
END;
$$;
DROP POLICY propagation_migration_list ON palisade.tenant;
