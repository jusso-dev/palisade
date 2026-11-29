-- Imported and offline discovery sources (#73): EVTX, CSV, osquery and offline-scan uploads.
-- Tenant-owned, with row-level security like every tenant table (0002, ADR 0016). An import is
-- written once, with its items, and never updated: it is also the audit record of who uploaded
-- which file, its size and digest, and how many rows were kept and rejected.

CREATE TYPE palisade.discovery_source AS ENUM ('evtx', 'csv', 'osquery', 'offline_scan');

CREATE TABLE palisade.discovery_import (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    source palisade.discovery_source NOT NULL,
    file_name text NOT NULL,
    uploaded_by text NOT NULL,
    uploaded_at timestamptz NOT NULL,
    bytes bigint NOT NULL,
    sha256 bytea NOT NULL,
    device_name text,
    item_count bigint NOT NULL,
    rejected_count bigint NOT NULL,
    skipped_count bigint NOT NULL,
    truncated boolean NOT NULL,
    -- The rejected rows listed (at most the import's limit) and the software records, as JSON
    -- arrays.
    rejected jsonb NOT NULL DEFAULT '[]',
    programs jsonb NOT NULL DEFAULT '[]',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT discovery_import_pkey PRIMARY KEY (id),
    CONSTRAINT discovery_import_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT discovery_import_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT discovery_import_sha256_length CHECK (octet_length(sha256) = 32),
    CONSTRAINT discovery_import_labels CHECK (
        char_length(file_name) BETWEEN 1 AND 256 AND char_length(uploaded_by) BETWEEN 1 AND 256
        AND (device_name IS NULL OR char_length(device_name) BETWEEN 1 AND 256)
    ),
    CONSTRAINT discovery_import_counts CHECK (
        bytes >= 0 AND item_count >= 0 AND rejected_count >= 0 AND skipped_count >= 0
    ),
    CONSTRAINT discovery_import_arrays CHECK (
        jsonb_typeof(rejected) = 'array' AND jsonb_typeof(programs) = 'array'
    )
);

CREATE INDEX discovery_import_recent_idx ON palisade.discovery_import (tenant_id, uploaded_at DESC);

CREATE TRIGGER discovery_import_touch BEFORE INSERT OR UPDATE ON palisade.discovery_import
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER discovery_import_keep_tenant BEFORE UPDATE ON palisade.discovery_import
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.discovery_import ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.discovery_import FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.discovery_import
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

-- Written once and removed with retention; never updated.
GRANT SELECT, INSERT, DELETE ON palisade.discovery_import TO palisade_runtime;

-- One imported item. Its file is the flat SHA-256, else the Authenticode SHA-256 (a SHA-1 never
-- identifies a file, ADR 0008/0017), indexed for deduplication across imports and sources.
CREATE TABLE palisade.discovery_item (
    tenant_id uuid NOT NULL,
    import_id uuid NOT NULL,
    ordinal integer NOT NULL,
    file_sha256 bytea NOT NULL,
    item jsonb NOT NULL,
    CONSTRAINT discovery_item_pkey PRIMARY KEY (tenant_id, import_id, ordinal),
    CONSTRAINT discovery_item_import_fkey FOREIGN KEY (tenant_id, import_id)
        REFERENCES palisade.discovery_import (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT discovery_item_sha256_length CHECK (octet_length(file_sha256) = 32),
    CONSTRAINT discovery_item_ordinal CHECK (ordinal >= 0),
    CONSTRAINT discovery_item_object CHECK (jsonb_typeof(item) = 'object')
);

CREATE INDEX discovery_item_file_idx ON palisade.discovery_item (tenant_id, file_sha256);

CREATE TRIGGER discovery_item_keep_tenant BEFORE UPDATE ON palisade.discovery_item
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.discovery_item ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.discovery_item FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.discovery_item
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, DELETE ON palisade.discovery_item TO palisade_runtime;
