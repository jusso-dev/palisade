-- Only v2 recovery approvals have a device-deliverable credential. The PLEF
-- envelope contains the original signature and is bound to tenant and row ID.
CREATE TABLE palisade.recovery_approval (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    id uuid NOT NULL,
    device_id uuid NOT NULL,
    metadata jsonb NOT NULL,
    sealed_grant bytea,
    PRIMARY KEY (tenant_id, id),
    CHECK ((metadata->>'id' = id::text AND metadata->>'tenant' = tenant_id::text
            AND metadata->>'device' = device_id::text AND metadata->'single_use' = 'true'::jsonb
            AND jsonb_typeof(metadata->'recovery') = 'object'
            AND jsonb_array_length(metadata->'nonce') = 16) IS TRUE),
    CHECK ((metadata->>'status' = 'active') = (sealed_grant IS NOT NULL))
);
CREATE UNIQUE INDEX recovery_approval_nonce ON palisade.recovery_approval (tenant_id, device_id, (metadata->'nonce'));
CREATE TABLE palisade.recovery_approval_audit (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    entry jsonb NOT NULL
);
CREATE INDEX recovery_approval_audit_tenant ON palisade.recovery_approval_audit (tenant_id, sequence);
ALTER TABLE palisade.recovery_approval ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.recovery_approval FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.recovery_approval
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
ALTER TABLE palisade.recovery_approval_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.recovery_approval_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.recovery_approval_audit
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT, UPDATE ON palisade.recovery_approval TO palisade_runtime;
GRANT SELECT, INSERT ON palisade.recovery_approval_audit TO palisade_runtime;
