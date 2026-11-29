-- Applications: files grouped for approval and reporting (#72).
--
-- An application and its members are tenant-owned, with row-level security
-- like every other tenant table (0002). A file is referred to by its
-- content SHA-256, the file repository's key (#64); the repository's own
-- tables are #127's, so there is no foreign key to them yet.

CREATE TYPE palisade.application_source AS ENUM
    ('heuristic', 'capture', 'catalogue', 'manual', 'learning');
CREATE TYPE palisade.application_role AS ENUM
    ('main_exe', 'exe', 'dll', 'driver', 'script', 'installer', 'uninstaller', 'updater', 'package');

CREATE TABLE palisade.application (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    custom_name boolean NOT NULL DEFAULT false,
    vendor text,
    version_min text,
    version_max text,
    source palisade.application_source NOT NULL,
    confidence smallint NOT NULL,
    shared_component boolean NOT NULL DEFAULT false,
    -- Grouping keys, publishers, install locations, product codes, package
    -- family names, tags and excluded files (hex SHA-256), each a text array.
    keys text[] NOT NULL DEFAULT '{}',
    publishers text[] NOT NULL DEFAULT '{}',
    install_locations text[] NOT NULL DEFAULT '{}',
    product_codes text[] NOT NULL DEFAULT '{}',
    pfns text[] NOT NULL DEFAULT '{}',
    tags text[] NOT NULL DEFAULT '{}',
    excluded text[] NOT NULL DEFAULT '{}',
    category text,
    first_seen timestamptz,
    last_active timestamptz,
    last_seen timestamptz,
    device_count integer NOT NULL DEFAULT 0,
    user_count integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT application_pkey PRIMARY KEY (id),
    CONSTRAINT application_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT application_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT application_name_length CHECK (char_length(name) BETWEEN 1 AND 200),
    CONSTRAINT application_confidence_range CHECK (confidence BETWEEN 0 AND 100),
    CONSTRAINT application_versions_together CHECK ((version_min IS NULL) = (version_max IS NULL)),
    CONSTRAINT application_counts CHECK (device_count >= 0 AND user_count >= 0)
);

CREATE INDEX application_tenant_name_idx ON palisade.application (tenant_id, name);

CREATE TRIGGER application_touch BEFORE INSERT OR UPDATE ON palisade.application
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER application_keep_tenant BEFORE UPDATE ON palisade.application
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.application ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.application FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.application
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.application TO palisade_runtime;

-- One file of an application. A file is in at most one application per
-- tenant: grouping places it once, and an edit moves it.
CREATE TABLE palisade.application_member (
    tenant_id uuid NOT NULL,
    application_id uuid NOT NULL,
    sha256 bytea NOT NULL,
    role palisade.application_role NOT NULL,
    confidence smallint NOT NULL,
    version text,
    pinned boolean NOT NULL DEFAULT false,
    CONSTRAINT application_member_pkey PRIMARY KEY (tenant_id, application_id, sha256),
    CONSTRAINT application_member_one_app UNIQUE (tenant_id, sha256),
    CONSTRAINT application_member_app_fkey FOREIGN KEY (tenant_id, application_id)
        REFERENCES palisade.application (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT application_member_sha256_length CHECK (octet_length(sha256) = 32),
    CONSTRAINT application_member_confidence_range CHECK (confidence BETWEEN 0 AND 100)
);

CREATE TRIGGER application_member_keep_tenant BEFORE UPDATE ON palisade.application_member
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.application_member ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.application_member FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.application_member
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.application_member TO palisade_runtime;
