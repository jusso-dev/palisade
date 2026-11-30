-- Full per-device file inventory for baseline drift (#480). Tenant-owned, with row-level
-- security like every tenant table (0002, ADR 0016).
--
-- Each enrolled device streams an initial snapshot under a monotonically increasing `generation`
-- (`seq = 1..=N`). When the final snapshot batch arrives, `device_inventory_state` flips
-- `active_generation` to that generation and sets `complete = true` in the same transaction.
-- Subsequent incremental deltas upsert live entries or mark removed paths with `removed_at`
-- (tombstones) so baseline drift (#77) can compute complete `missing` results (`partial = false`).

CREATE TABLE palisade.device_inventory_state (
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    active_generation bigint NOT NULL DEFAULT 0,
    active_seq bigint NOT NULL DEFAULT 0,
    active_count bigint NOT NULL DEFAULT 0,
    staging_generation bigint NOT NULL DEFAULT 0,
    staging_seq bigint NOT NULL DEFAULT 0,
    staging_count bigint NOT NULL DEFAULT 0,
    complete boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL,
    CONSTRAINT device_inventory_state_pkey PRIMARY KEY (tenant_id, device_id),
    CONSTRAINT device_inventory_state_tenant_fkey FOREIGN KEY (tenant_id)
        REFERENCES palisade.tenant (id),
    CONSTRAINT device_inventory_state_gens CHECK (
        active_generation >= 0 AND active_seq >= 0 AND active_count >= 0
        AND staging_generation >= 0 AND staging_seq >= 0 AND staging_count >= 0
    )
);

CREATE TRIGGER device_inventory_state_keep_tenant BEFORE UPDATE ON palisade.device_inventory_state
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.device_inventory_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.device_inventory_state FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.device_inventory_state
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.device_inventory_state TO palisade_runtime;

CREATE TABLE palisade.device_inventory_file (
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    generation bigint NOT NULL,
    path_hash bytea NOT NULL,
    path text NOT NULL,
    sha256 bytea NOT NULL,
    authenticode_sha256 bytea,
    size_bytes bigint,
    fixed_volume boolean,
    user_writable boolean,
    observed_at timestamptz NOT NULL,
    removed_at timestamptz,
    CONSTRAINT device_inventory_file_pkey PRIMARY KEY (tenant_id, device_id, generation, path_hash),
    CONSTRAINT device_inventory_file_tenant_fkey FOREIGN KEY (tenant_id)
        REFERENCES palisade.tenant (id),
    CONSTRAINT device_inventory_file_generation CHECK (generation >= 1),
    CONSTRAINT device_inventory_file_path_hash_length CHECK (octet_length(path_hash) = 32),
    CONSTRAINT device_inventory_file_path_length CHECK (char_length(path) BETWEEN 1 AND 32767),
    CONSTRAINT device_inventory_file_sha256_length CHECK (octet_length(sha256) = 32),
    CONSTRAINT device_inventory_file_auth_length CHECK (
        authenticode_sha256 IS NULL OR octet_length(authenticode_sha256) = 32
    ),
    CONSTRAINT device_inventory_file_size CHECK (size_bytes IS NULL OR size_bytes >= 0)
);

CREATE INDEX device_inventory_file_live_idx
    ON palisade.device_inventory_file (tenant_id, device_id, generation)
    WHERE removed_at IS NULL;

CREATE TRIGGER device_inventory_file_keep_tenant BEFORE UPDATE ON palisade.device_inventory_file
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.device_inventory_file ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.device_inventory_file FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.device_inventory_file
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.device_inventory_file TO palisade_runtime;
