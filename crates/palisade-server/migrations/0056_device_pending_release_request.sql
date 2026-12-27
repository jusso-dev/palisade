-- Persist four-eyes device release requests (#222) so dual-approval release
-- workflows survive server restarts and work across HA replicas.
CREATE TABLE palisade.device_pending_release_request (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    id uuid NOT NULL,
    device_id uuid NOT NULL,
    issuer_id uuid NOT NULL,
    approver_id uuid,
    status text NOT NULL CHECK (status IN ('pending_approval', 'active')),
    metadata jsonb NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CHECK ((status = 'pending_approval' AND approver_id IS NULL)
           OR (status = 'active' AND approver_id IS NOT NULL AND approver_id <> issuer_id)),
    CHECK ((metadata->>'id' = id::text
            AND metadata->>'tenant' = tenant_id::text
            AND metadata->>'device' = device_id::text
            AND metadata->>'issuer' = issuer_id::text
            AND metadata->>'status' = status) IS TRUE)
);
CREATE INDEX device_pending_release_request_tenant_status
    ON palisade.device_pending_release_request (tenant_id, status, id);

ALTER TABLE palisade.device_pending_release_request ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.device_pending_release_request FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.device_pending_release_request
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.device_pending_release_request TO palisade_runtime;
