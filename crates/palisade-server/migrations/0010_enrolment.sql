-- Enrolment, device identity, certificate history and published policy tables (#223, #127).
--
-- Every tenant-owned table carries `tenant_id uuid NOT NULL`, composite foreign keys
-- including `tenant_id`, a `keep_tenant()` update trigger, and ENABLE + FORCE ROW LEVEL
-- SECURITY keyed on `palisade.current_tenant_ids()` (ADR 0006, ADR 0016).

CREATE TABLE palisade.registration_code (
    tenant_id uuid NOT NULL,
    code_hash bytea NOT NULL,
    group_id uuid NOT NULL,
    expires_at timestamptz,
    max_uses integer,
    uses integer NOT NULL DEFAULT 0,
    revoked boolean NOT NULL DEFAULT false,
    allowed_sources text[] NOT NULL DEFAULT '{}',
    require_hardware_key boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT registration_code_pkey PRIMARY KEY (tenant_id, code_hash),
    CONSTRAINT registration_code_tenant_fkey FOREIGN KEY (tenant_id)
        REFERENCES palisade.tenant (id),
    CONSTRAINT registration_code_group_fkey FOREIGN KEY (tenant_id, group_id)
        REFERENCES palisade.computer_group (tenant_id, id),
    CONSTRAINT registration_code_hash_length CHECK (octet_length(code_hash) = 32),
    CONSTRAINT registration_code_uses_nonneg CHECK (uses >= 0),
    CONSTRAINT registration_code_max_uses_nonneg CHECK (max_uses IS NULL OR max_uses >= 0)
);

CREATE TRIGGER registration_code_keep_tenant BEFORE UPDATE ON palisade.registration_code
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.registration_code ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.registration_code FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.registration_code
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.registration_code TO palisade_runtime;

CREATE TABLE palisade.device (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    group_id uuid NOT NULL,
    key_sha256 bytea NOT NULL,
    cert_serial bytea NOT NULL,
    key_protection text NOT NULL,
    hostname text NOT NULL,
    enrolled_at timestamptz NOT NULL,
    last_seen timestamptz,
    revoked boolean NOT NULL DEFAULT false,
    CONSTRAINT device_pkey PRIMARY KEY (tenant_id, id),
    CONSTRAINT device_tenant_fkey FOREIGN KEY (tenant_id)
        REFERENCES palisade.tenant (id),
    CONSTRAINT device_group_fkey FOREIGN KEY (tenant_id, group_id)
        REFERENCES palisade.computer_group (tenant_id, id),
    CONSTRAINT device_key_sha256_length CHECK (octet_length(key_sha256) = 32),
    CONSTRAINT device_cert_serial_length CHECK (octet_length(cert_serial) BETWEEN 1 AND 32),
    CONSTRAINT device_key_protection_values CHECK (key_protection IN ('hardware', 'software')),
    CONSTRAINT device_hostname_length CHECK (char_length(hostname) BETWEEN 1 AND 255)
);

CREATE INDEX device_active_cert_idx
    ON palisade.device (tenant_id, cert_serial, key_sha256)
    WHERE NOT revoked;

CREATE TRIGGER device_keep_tenant BEFORE UPDATE ON palisade.device
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.device ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.device FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.device
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.device TO palisade_runtime;

CREATE TABLE palisade.device_certificate (
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    serial bytea NOT NULL,
    key_sha256 bytea NOT NULL,
    key_protection text NOT NULL,
    issued_at timestamptz NOT NULL,
    superseded_at timestamptz,
    revoked_at timestamptz,
    CONSTRAINT device_certificate_pkey PRIMARY KEY (tenant_id, device_id, serial),
    CONSTRAINT device_certificate_tenant_fkey FOREIGN KEY (tenant_id)
        REFERENCES palisade.tenant (id),
    CONSTRAINT device_certificate_device_fkey FOREIGN KEY (tenant_id, device_id)
        REFERENCES palisade.device (tenant_id, id),
    CONSTRAINT device_certificate_serial_length CHECK (octet_length(serial) BETWEEN 1 AND 32),
    CONSTRAINT device_certificate_key_sha256_length CHECK (octet_length(key_sha256) = 32),
    CONSTRAINT device_certificate_key_protection_values CHECK (
        key_protection IN ('hardware', 'software')
    )
);

CREATE TRIGGER device_certificate_keep_tenant BEFORE UPDATE ON palisade.device_certificate
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.device_certificate ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.device_certificate FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.device_certificate
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.device_certificate TO palisade_runtime;

CREATE TABLE palisade.published_policy (
    tenant_id uuid NOT NULL,
    group_id uuid NOT NULL,
    version bigint NOT NULL,
    bundle_hash bytea NOT NULL,
    envelope bytea NOT NULL,
    published_at timestamptz NOT NULL,
    CONSTRAINT published_policy_pkey PRIMARY KEY (tenant_id, group_id),
    CONSTRAINT published_policy_tenant_fkey FOREIGN KEY (tenant_id)
        REFERENCES palisade.tenant (id),
    CONSTRAINT published_policy_group_fkey FOREIGN KEY (tenant_id, group_id)
        REFERENCES palisade.computer_group (tenant_id, id),
    CONSTRAINT published_policy_version_pos CHECK (version >= 1),
    CONSTRAINT published_policy_hash_length CHECK (octet_length(bundle_hash) = 32),
    CONSTRAINT published_policy_envelope_nonempty CHECK (octet_length(envelope) >= 1)
);

CREATE TRIGGER published_policy_keep_tenant BEFORE UPDATE ON palisade.published_policy
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.published_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.published_policy FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.published_policy
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.published_policy TO palisade_runtime;

-- Replay-protection nonces for enrolment and certificate renewal.
CREATE TABLE palisade.enrol_nonce (
    nonce bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    CONSTRAINT enrol_nonce_pkey PRIMARY KEY (nonce),
    CONSTRAINT enrol_nonce_length CHECK (octet_length(nonce) BETWEEN 1 AND 64)
);

CREATE INDEX enrol_nonce_expires_idx ON palisade.enrol_nonce (expires_at);

GRANT SELECT, INSERT, DELETE ON palisade.enrol_nonce TO palisade_runtime;
