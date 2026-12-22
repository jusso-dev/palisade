-- Durable management state (ADR 0023).
--
-- One row per stored object: a user, a session, a policy, an approval. The
-- server keeps a checked copy in memory. Every change is written here in the
-- same transaction as its audit record.

-- The number of the last change to management state. Changes take this row's
-- lock, so they run one at a time across every server, and each request reads
-- it to learn whether the server's copy is old.
CREATE TABLE palisade.mgmt_head (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    version bigint NOT NULL DEFAULT 0 CHECK (version >= 0)
);
INSERT INTO palisade.mgmt_head DEFAULT VALUES;
GRANT SELECT, UPDATE ON palisade.mgmt_head TO palisade_runtime;

-- Which tenants exist. The server must know this before it can set a tenant
-- scope, so this table has no row-level security. It holds IDs only.
CREATE TABLE palisade.tenant_index (
    id uuid PRIMARY KEY REFERENCES palisade.tenant (id)
);
GRANT SELECT, INSERT ON palisade.tenant_index TO palisade_runtime;

CREATE FUNCTION palisade.index_tenant() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO palisade.tenant_index (id) VALUES (NEW.id) ON CONFLICT DO NOTHING;
    RETURN NULL;
END
$$;
CREATE TRIGGER tenant_index AFTER INSERT ON palisade.tenant
    FOR EACH ROW EXECUTE FUNCTION palisade.index_tenant();

-- The owner is subject to row-level security while it is forced, and has no
-- scope here. Lift that for the copy only; the migration is one transaction.
ALTER TABLE palisade.tenant NO FORCE ROW LEVEL SECURITY;
INSERT INTO palisade.tenant_index (id) SELECT id FROM palisade.tenant;
ALTER TABLE palisade.tenant FORCE ROW LEVEL SECURITY;

CREATE TABLE palisade.mgmt_object (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    kind text NOT NULL CHECK (kind ~ '^[a-z0-9_.]{1,64}$'),
    key text NOT NULL CHECK (octet_length(key) <= 2048),
    -- The change that last wrote or deleted this object.
    version bigint NOT NULL CHECK (version > 0),
    -- The shape of the document. A server refuses one newer than it knows.
    format integer NOT NULL DEFAULT 1 CHECK (format > 0),
    deleted boolean NOT NULL DEFAULT false,
    -- Exactly one of these is set, and neither once the object is deleted.
    -- Kinds that hold secrets, or could, use `sealed`.
    -- `json`, not `jsonb`: it keeps the text as written, NUL escapes included.
    doc json,
    sealed bytea,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT mgmt_object_pkey PRIMARY KEY (tenant_id, kind, key),
    CONSTRAINT mgmt_object_body CHECK (
        num_nonnulls(doc, sealed) = CASE WHEN deleted THEN 0 ELSE 1 END
    )
);
CREATE INDEX mgmt_object_version_idx ON palisade.mgmt_object (version);

CREATE TRIGGER mgmt_object_keep_tenant BEFORE UPDATE ON palisade.mgmt_object
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.mgmt_object ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.mgmt_object FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.mgmt_object
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.mgmt_object TO palisade_runtime;
