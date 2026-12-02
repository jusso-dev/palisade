-- Small, indexed dimensions of the current enrolled fileid.v1 record. Stored
-- generated columns cover existing identities and follow accepted refreshes.
CREATE TYPE palisade.prevalence_identity AS (
    leaf text, pca text, product text, file_version text, product_version text
);

CREATE FUNCTION palisade.identity_text(field jsonb) RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT CASE WHEN jsonb_typeof(field) = 'string' THEN nullif(btrim(field #>> '{}'), '') END
$$;

CREATE FUNCTION palisade.identity_tbs(cert jsonb) RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT CASE WHEN cert->>'tbs_hash_sha256' COLLATE "C" ~ '^[a-fA-F0-9]{64}$'
                      AND jsonb_typeof(cert->'tbs_hash_sha256') = 'string'
                THEN lower(cert->>'tbs_hash_sha256') END
$$;

CREATE FUNCTION palisade.prevalence_identity(raw text) RETURNS palisade.prevalence_identity
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    -- The wire format admits strings (e.g. escaped NUL) outside jsonb's
    -- domain. Keep the original record usable and leave dimensions unknown.
    WITH record AS MATERIALIZED (
        SELECT CASE WHEN pg_input_is_valid(raw, 'jsonb') THEN raw::jsonb END AS j
    ), facts AS (
        SELECT CASE WHEN j#>>'{signing_state,status}' = 'computed'
                     AND j#>>'{signing_state,value,state}' = 'trusted'
                    THEN j#>'{signing_state,value,signer}' END AS signer,
               CASE WHEN j#>>'{pe,status}' = 'computed' THEN j#>'{pe,value,version}' END AS v,
               CASE WHEN j#>>'{installer,status}' = 'computed' THEN j#>'{installer,value}' END AS installer
        FROM record
    )
    SELECT palisade.identity_tbs(signer->'leaf'), palisade.identity_tbs(signer->'pca'),
           coalesce(palisade.identity_text(signer->'product_name'), palisade.identity_text(v->'product_name')),
           coalesce(palisade.identity_text(v->'file_version_quad'), palisade.identity_text(v->'file_version')),
           coalesce(palisade.identity_text(v->'product_version_quad'), palisade.identity_text(v->'product_version'),
                    palisade.identity_text(installer->'product_version'))
    FROM facts
$$;

ALTER TABLE palisade.file_identity ADD COLUMN prevalence palisade.prevalence_identity
    GENERATED ALWAYS AS (palisade.prevalence_identity(content)) STORED;
CREATE INDEX file_identity_leaf ON palisade.file_identity (tenant_id, ((prevalence).leaf))
    WHERE (prevalence).leaf IS NOT NULL;
CREATE INDEX file_identity_pca ON palisade.file_identity (tenant_id, ((prevalence).pca))
    WHERE (prevalence).pca IS NOT NULL;
