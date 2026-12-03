-- Authenticated fileid.v1 content is shared by hash within a tenant. Device observations
-- and outstanding recomputation permissions are scoped to their reporting device.
CREATE TABLE palisade.file_identity (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id) ON DELETE CASCADE,
    sha256 bytea NOT NULL CHECK (octet_length(sha256) = 32),
    lib_version text NOT NULL,
    content text NOT NULL,
    first_stored_micros bigint NOT NULL,
    PRIMARY KEY (tenant_id, sha256)
);
ALTER TABLE palisade.file_identity ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.file_identity FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.file_identity
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT, UPDATE (content, lib_version) ON palisade.file_identity TO palisade_runtime;

CREATE TABLE palisade.file_observation (
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    sha256 bytea NOT NULL,
    observation text NOT NULL,
    PRIMARY KEY (tenant_id, device_id, sha256),
    FOREIGN KEY (tenant_id, device_id) REFERENCES palisade.device (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, sha256) REFERENCES palisade.file_identity (tenant_id, sha256) ON DELETE CASCADE
);
ALTER TABLE palisade.file_observation ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.file_observation FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.file_observation
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT, UPDATE (observation) ON palisade.file_observation TO palisade_runtime;

CREATE TABLE palisade.file_identity_claim (
    tenant_id uuid NOT NULL,
    sha256 bytea NOT NULL CHECK (octet_length(sha256) = 32),
    device_id uuid NOT NULL,
    lib_version text NOT NULL,
    expires_micros bigint NOT NULL,
    PRIMARY KEY (tenant_id, sha256),
    FOREIGN KEY (tenant_id, device_id) REFERENCES palisade.device (tenant_id, id) ON DELETE CASCADE
);
ALTER TABLE palisade.file_identity_claim ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.file_identity_claim FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.file_identity_claim
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT, UPDATE (lib_version), DELETE ON palisade.file_identity_claim TO palisade_runtime;

CREATE TABLE palisade.file_identity_refresh (
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    sha256 bytea NOT NULL CHECK (octet_length(sha256) = 32),
    PRIMARY KEY (tenant_id, device_id, sha256),
    FOREIGN KEY (tenant_id, device_id) REFERENCES palisade.device (tenant_id, id) ON DELETE CASCADE
);
ALTER TABLE palisade.file_identity_refresh ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.file_identity_refresh FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.file_identity_refresh
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT, DELETE ON palisade.file_identity_refresh TO palisade_runtime;
