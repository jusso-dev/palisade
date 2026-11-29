-- Golden-image and reference baselines, drift reports and their runs (#77). Tenant-owned, with
-- row-level security like every tenant table (0002, ADR 0016). A baseline is immutable: each
-- capture under a name is a new version, and the runtime role cannot update one.

CREATE TYPE palisade.baseline_source AS ENUM ('device_snapshot', 'template_image', 'offline_scan');

CREATE TABLE palisade.baseline (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    version integer NOT NULL,
    description text,
    source palisade.baseline_source NOT NULL,
    -- The device it was captured from, or the imported file's SHA-256.
    source_ref text NOT NULL,
    os text,
    os_build text,
    arch text,
    tags text[] NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL,
    created_by text NOT NULL,
    -- The SHA-256 of the sorted entries. Not signed yet.
    digest bytea NOT NULL,
    confidence smallint NOT NULL,
    partial boolean NOT NULL,
    -- The capture filter, applied to the device's side when drift is computed.
    filter jsonb NOT NULL,
    entry_count bigint NOT NULL,
    CONSTRAINT baseline_pkey PRIMARY KEY (id),
    CONSTRAINT baseline_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT baseline_tenant_name_version_key UNIQUE (tenant_id, name, version),
    CONSTRAINT baseline_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT baseline_digest_length CHECK (octet_length(digest) = 32),
    CONSTRAINT baseline_version_positive CHECK (version >= 1),
    CONSTRAINT baseline_confidence_range CHECK (confidence BETWEEN 0 AND 100),
    CONSTRAINT baseline_entry_count CHECK (entry_count >= 0),
    CONSTRAINT baseline_labels CHECK (
        char_length(name) BETWEEN 1 AND 256 AND char_length(created_by) BETWEEN 1 AND 256
        AND char_length(source_ref) BETWEEN 1 AND 256
        AND (description IS NULL OR char_length(description) BETWEEN 1 AND 256)
        AND (os IS NULL OR char_length(os) BETWEEN 1 AND 256)
        AND (os_build IS NULL OR char_length(os_build) BETWEEN 1 AND 256)
        AND (arch IS NULL OR char_length(arch) BETWEEN 1 AND 256)
        AND cardinality(tags) <= 32
    ),
    CONSTRAINT baseline_filter_object CHECK (jsonb_typeof(filter) = 'object')
);

CREATE INDEX baseline_name_idx ON palisade.baseline (tenant_id, name, version DESC);

CREATE TRIGGER baseline_keep_tenant BEFORE UPDATE ON palisade.baseline
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.baseline ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.baseline FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.baseline
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

-- Immutable: written once, never updated or deleted by the server.
GRANT SELECT, INSERT ON palisade.baseline TO palisade_runtime;

-- One file of a baseline, indexed by hash and by path for drift lookups.
CREATE TABLE palisade.baseline_entry (
    tenant_id uuid NOT NULL,
    baseline_id uuid NOT NULL,
    ordinal integer NOT NULL,
    sha256 bytea NOT NULL,
    path text,
    entry jsonb NOT NULL,
    CONSTRAINT baseline_entry_pkey PRIMARY KEY (tenant_id, baseline_id, ordinal),
    CONSTRAINT baseline_entry_baseline_fkey FOREIGN KEY (tenant_id, baseline_id)
        REFERENCES palisade.baseline (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT baseline_entry_sha256_length CHECK (octet_length(sha256) = 32),
    CONSTRAINT baseline_entry_ordinal CHECK (ordinal >= 0),
    CONSTRAINT baseline_entry_path_length CHECK (path IS NULL OR char_length(path) <= 32767),
    CONSTRAINT baseline_entry_object CHECK (jsonb_typeof(entry) = 'object')
);

CREATE INDEX baseline_entry_sha256_idx ON palisade.baseline_entry (tenant_id, baseline_id, sha256);

CREATE TRIGGER baseline_entry_keep_tenant BEFORE UPDATE ON palisade.baseline_entry
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

-- Written once: an entry's ordinal is below its baseline's entry_count. A capture fills every
-- ordinal in its own transaction, so once it commits any further entry repeats an ordinal and the
-- primary key refuses it, and the header's count and digest always describe the stored entries.
CREATE FUNCTION palisade.baseline_entry_in_range() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $$
BEGIN
    -- Another tenant's row is row-level security's to refuse.
    IF (NEW.tenant_id = ANY (palisade.current_tenant_ids())) IS NOT TRUE THEN
        RETURN NEW;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM palisade.baseline b
        WHERE b.tenant_id = NEW.tenant_id AND b.id = NEW.baseline_id AND NEW.ordinal < b.entry_count
    ) THEN
        RAISE EXCEPTION 'baseline_entry.ordinal % is outside its baseline', NEW.ordinal
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER baseline_entry_in_range BEFORE INSERT ON palisade.baseline_entry
    FOR EACH ROW EXECUTE FUNCTION palisade.baseline_entry_in_range();

ALTER TABLE palisade.baseline_entry ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.baseline_entry FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.baseline_entry
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT ON palisade.baseline_entry TO palisade_runtime;

-- A saved drift report: target, reference, match mode, filters, schedule and thresholds, as JSON.
CREATE TABLE palisade.drift_report (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    definition jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT drift_report_pkey PRIMARY KEY (id),
    CONSTRAINT drift_report_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT drift_report_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    CONSTRAINT drift_report_name_length CHECK (char_length(name) BETWEEN 1 AND 200),
    CONSTRAINT drift_report_object CHECK (jsonb_typeof(definition) = 'object')
);

CREATE TRIGGER drift_report_touch BEFORE INSERT OR UPDATE ON palisade.drift_report
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER drift_report_keep_tenant BEFORE UPDATE ON palisade.drift_report
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.drift_report ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.drift_report FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.drift_report
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.drift_report TO palisade_runtime;

-- One run of a report. Written once; removed with its report.
CREATE TABLE palisade.drift_run (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    report_id uuid NOT NULL,
    ran_at timestamptz NOT NULL,
    alerts integer NOT NULL,
    run jsonb NOT NULL,
    CONSTRAINT drift_run_pkey PRIMARY KEY (id),
    CONSTRAINT drift_run_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT drift_run_report_fkey FOREIGN KEY (tenant_id, report_id)
        REFERENCES palisade.drift_report (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT drift_run_alerts CHECK (alerts >= 0),
    CONSTRAINT drift_run_object CHECK (jsonb_typeof(run) = 'object')
);

CREATE INDEX drift_run_recent_idx ON palisade.drift_run (tenant_id, report_id, ran_at DESC);

CREATE TRIGGER drift_run_keep_tenant BEFORE UPDATE ON palisade.drift_run
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.drift_run ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.drift_run FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.drift_run
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, DELETE ON palisade.drift_run TO palisade_runtime;
