-- A production schedule is an explicit opt-in on one reference-only pin.
-- Captures, legacy reports and existing assignments start unscheduled.
ALTER TABLE palisade.drift_report ADD COLUMN assignment_managed boolean NOT NULL DEFAULT false;

ALTER TABLE palisade.group_baseline
    ADD COLUMN report_id uuid,
    ADD COLUMN last_run_micros bigint,
    ADD FOREIGN KEY (tenant_id, report_id)
        REFERENCES palisade.drift_report (tenant_id, id),
    ADD CHECK (report_id IS NULL OR mode = 'reference_only'),
    ADD CHECK (last_run_micros IS NULL OR report_id IS NOT NULL);
CREATE INDEX group_baseline_scheduled ON palisade.group_baseline (tenant_id, group_id)
    WHERE report_id IS NOT NULL;

-- Keep the pin and report IDs even after reassignment or deletion.
CREATE TABLE palisade.group_baseline_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    group_id uuid NOT NULL,
    baseline_id uuid NOT NULL,
    report_id uuid,
    run_id uuid,
    mode palisade.group_baseline_mode,
    target_arch text,
    action text NOT NULL CHECK (action IN ('assign','remove','run')),
    actor text NOT NULL,
    token_id text,
    recorded_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE palisade.group_baseline_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.group_baseline_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.group_baseline_audit
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT ON palisade.group_baseline_audit TO palisade_runtime;
