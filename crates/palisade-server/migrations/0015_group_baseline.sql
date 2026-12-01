-- Assignment pins an immutable capture (one row per group). Existing groups
-- and historical captures acquire no assignment when upgrading.
CREATE TYPE palisade.group_baseline_mode AS ENUM ('reference_only', 'trust_source');
CREATE TABLE palisade.group_baseline (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    group_id uuid NOT NULL,
    baseline_id uuid NOT NULL,
    mode palisade.group_baseline_mode NOT NULL DEFAULT 'reference_only',
    target_arch text NOT NULL CHECK (char_length(target_arch) BETWEEN 1 AND 32),
    assigned_by text NOT NULL,
    PRIMARY KEY (tenant_id, group_id),
    FOREIGN KEY (tenant_id, group_id) REFERENCES palisade.computer_group (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, baseline_id) REFERENCES palisade.baseline (tenant_id, id)
);
CREATE TRIGGER group_baseline_keep_tenant BEFORE UPDATE ON palisade.group_baseline
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();
ALTER TABLE palisade.group_baseline ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.group_baseline FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.group_baseline
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.group_baseline TO palisade_runtime;
