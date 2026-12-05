-- Standard break-glass unlock persistence (#222): tokens, per-group Argon2id
-- stop-code hashes (plaintext is never stored), escrowed per-device daily
-- secrets (PLEF ciphertext), pending CLI lockout resets, pending signed
-- release commands, and an append-only audit log.
CREATE TABLE palisade.unlock_token (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    id uuid NOT NULL,
    device_id uuid NOT NULL,
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 16),
    metadata jsonb NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CHECK ((metadata->>'id' = id::text
            AND metadata->>'tenant' = tenant_id::text
            AND metadata->>'device' = device_id::text
            AND COALESCE(metadata->'recovery', 'null'::jsonb) = 'null'::jsonb
            AND jsonb_array_length(metadata->'nonce') = 16) IS TRUE)
);
CREATE UNIQUE INDEX unlock_token_nonce
    ON palisade.unlock_token (tenant_id, device_id, nonce);
CREATE INDEX unlock_token_device
    ON palisade.unlock_token (tenant_id, device_id, id);

CREATE TABLE palisade.group_stop_code (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    group_id uuid NOT NULL,
    version bigint NOT NULL CHECK (version >= 1),
    hash_encoded text NOT NULL,
    rotated_at text NOT NULL,
    rotated_by uuid NOT NULL,
    PRIMARY KEY (tenant_id, group_id)
);

CREATE TABLE palisade.device_daily_secret (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    device_id uuid NOT NULL,
    sealed bytea NOT NULL,
    PRIMARY KEY (tenant_id, device_id)
);

CREATE TABLE palisade.device_cli_lockout_reset (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    device_id uuid NOT NULL,
    reset_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, device_id)
);

CREATE TABLE palisade.device_pending_release (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    device_id uuid NOT NULL,
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 16),
    encoded bytea NOT NULL,
    PRIMARY KEY (tenant_id, device_id)
);

CREATE TABLE palisade.unlock_audit (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    entry jsonb NOT NULL
);
CREATE INDEX unlock_audit_tenant
    ON palisade.unlock_audit (tenant_id, sequence);

ALTER TABLE palisade.unlock_token ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.unlock_token FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.unlock_token
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

ALTER TABLE palisade.group_stop_code ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.group_stop_code FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.group_stop_code
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

ALTER TABLE palisade.device_daily_secret ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.device_daily_secret FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.device_daily_secret
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

ALTER TABLE palisade.device_cli_lockout_reset ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.device_cli_lockout_reset FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.device_cli_lockout_reset
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

ALTER TABLE palisade.device_pending_release ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.device_pending_release FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.device_pending_release
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

ALTER TABLE palisade.unlock_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.unlock_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.unlock_audit
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE ON palisade.unlock_token TO palisade_runtime;
GRANT SELECT, INSERT, UPDATE ON palisade.group_stop_code TO palisade_runtime;
GRANT SELECT, INSERT, UPDATE ON palisade.device_daily_secret TO palisade_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.device_cli_lockout_reset TO palisade_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.device_pending_release TO palisade_runtime;
GRANT SELECT, INSERT ON palisade.unlock_audit TO palisade_runtime;
