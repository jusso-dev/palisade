-- Keep one small committed delta per device. Older writers leave the recorded
-- cursor behind, so a reader that missed their writes reseeds from live rows.
ALTER TABLE palisade.device_inventory_state
    ADD COLUMN drift_generation bigint,
    ADD COLUMN drift_seq bigint,
    ADD COLUMN drift_path_hashes bytea[] CHECK (cardinality(drift_path_hashes) <= 128);

-- Replacing identity content can change an untouched file's drift. Increment
-- the tenant revision in the same transaction, including for older writers.
CREATE TABLE palisade.drift_identity_revision (
    tenant_id uuid PRIMARY KEY REFERENCES palisade.tenant (id) ON DELETE CASCADE,
    revision bigint NOT NULL
);
ALTER TABLE palisade.drift_identity_revision ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.drift_identity_revision FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.drift_identity_revision
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT, UPDATE (revision) ON palisade.drift_identity_revision TO palisade_runtime;

CREATE FUNCTION palisade.drift_identity_changed() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    INSERT INTO palisade.drift_identity_revision AS r (tenant_id, revision)
        SELECT id, 1 FROM palisade.tenant WHERE id = COALESCE(NEW.tenant_id, OLD.tenant_id)
        ON CONFLICT (tenant_id) DO UPDATE SET revision = r.revision + 1;
    RETURN NULL;
END
$$;
CREATE TRIGGER drift_identity_changed AFTER INSERT OR UPDATE OR DELETE
    ON palisade.file_identity FOR EACH ROW EXECUTE FUNCTION palisade.drift_identity_changed();
