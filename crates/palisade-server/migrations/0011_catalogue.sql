-- The accepted and pending catalogues, settings and overlay change together.
CREATE TABLE palisade.catalogue (
    tenant_id uuid PRIMARY KEY REFERENCES palisade.tenant (id),
    revision bigint NOT NULL CHECK (revision > 0),
    state jsonb NOT NULL CHECK (jsonb_typeof(state) = 'object')
);
CREATE TRIGGER catalogue_keep_tenant BEFORE UPDATE ON palisade.catalogue
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();
ALTER TABLE palisade.catalogue ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.catalogue FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.catalogue
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT, UPDATE ON palisade.catalogue TO palisade_runtime;
