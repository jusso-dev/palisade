-- The device listener authenticates the device ID and tenant from its certificate.
CREATE TABLE palisade.device_health (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    device_id uuid NOT NULL,
    received_us bigint NOT NULL,
    summary jsonb NOT NULL CHECK (summary IN ('"healthy"', '"degraded"', '"unhealthy"')),
    detail_us bigint,
    detail jsonb,
    PRIMARY KEY (tenant_id, device_id),
    CHECK ((detail_us IS NULL) = (detail IS NULL)),
    CHECK (detail_us <= received_us),
    CHECK (jsonb_typeof(detail) = 'object' AND octet_length(detail::text) <= 262144)
);
CREATE TRIGGER device_health_keep_tenant BEFORE UPDATE ON palisade.device_health
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();
ALTER TABLE palisade.device_health ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.device_health FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.device_health
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT, UPDATE ON palisade.device_health TO palisade_runtime;
