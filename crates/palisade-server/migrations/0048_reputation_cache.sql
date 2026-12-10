-- Advisory file reputation cache (#206).
--
-- One verdict per file and provider until `expires_at`, `unknown` answers
-- included (negative caching). `reputation_cache` is tenant-owned and under
-- row-level security. `reputation_cache_shared` holds answers from public
-- providers only, for tenants that opted in to sharing them; it holds hashes
-- and provider verdicts, never tenant data.
CREATE TABLE palisade.reputation_cache (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    hash bytea NOT NULL CHECK (octet_length(hash) = 32),
    provider text NOT NULL CHECK (provider ~ '^[a-z0-9_-]{1,64}$'),
    verdict jsonb NOT NULL CHECK (jsonb_typeof(verdict) = 'object'),
    fetched_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, hash, provider),
    CHECK (expires_at > fetched_at)
);
CREATE INDEX reputation_cache_expiry
    ON palisade.reputation_cache (tenant_id, expires_at);

CREATE TRIGGER reputation_cache_keep_tenant BEFORE UPDATE ON palisade.reputation_cache
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.reputation_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.reputation_cache FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.reputation_cache
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.reputation_cache TO palisade_runtime;

CREATE TABLE palisade.reputation_cache_shared (
    hash bytea NOT NULL CHECK (octet_length(hash) = 32),
    provider text NOT NULL CHECK (provider ~ '^[a-z0-9_-]{1,64}$'),
    verdict jsonb NOT NULL CHECK (jsonb_typeof(verdict) = 'object'),
    fetched_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (hash, provider),
    CHECK (expires_at > fetched_at)
);
CREATE INDEX reputation_cache_shared_expiry
    ON palisade.reputation_cache_shared (expires_at);

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.reputation_cache_shared TO palisade_runtime;
