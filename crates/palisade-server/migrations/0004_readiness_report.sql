-- Enforcement readiness reports (#71): the result of a lookback analysis that replays recorded
-- decision events against a policy. Tenant-owned, with row-level security like every tenant
-- table (0002, ADR 0016). Reports are written once and never updated.

CREATE TABLE palisade.readiness_report (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    -- The group the analysis ran for, if it ran for one. Groups are deleted with their reports.
    group_id uuid,
    policy_id uuid NOT NULL,
    policy_revision bigint NOT NULL,
    window_from timestamptz NOT NULL,
    window_until timestamptz NOT NULL,
    devices bigint NOT NULL,
    devices_ready bigint NOT NULL,
    would_block bigint NOT NULL,
    report jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 1,
    CONSTRAINT readiness_report_pkey PRIMARY KEY (id),
    CONSTRAINT readiness_report_tenant_fkey FOREIGN KEY (tenant_id) REFERENCES palisade.tenant (id),
    -- The group is always in the same tenant: the key includes tenant_id.
    CONSTRAINT readiness_report_group_fkey FOREIGN KEY (tenant_id, group_id)
        REFERENCES palisade.computer_group (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT readiness_report_window CHECK (window_from < window_until),
    CONSTRAINT readiness_report_counts CHECK (
        policy_revision >= 0 AND devices >= 0 AND would_block >= 0
        AND devices_ready BETWEEN 0 AND devices
    ),
    CONSTRAINT readiness_report_object CHECK (jsonb_typeof(report) = 'object')
);

CREATE INDEX readiness_report_recent_idx ON palisade.readiness_report (tenant_id, created_at DESC);
CREATE INDEX readiness_report_group_idx ON palisade.readiness_report (tenant_id, group_id, created_at DESC);

CREATE TRIGGER readiness_report_touch BEFORE INSERT OR UPDATE ON palisade.readiness_report
    FOR EACH ROW EXECUTE FUNCTION palisade.touch_row();
CREATE TRIGGER readiness_report_keep_tenant BEFORE UPDATE ON palisade.readiness_report
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.readiness_report ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.readiness_report FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.readiness_report
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

-- Written once, read many times, and removed with retention; never updated.
GRANT SELECT, INSERT, DELETE ON palisade.readiness_report TO palisade_runtime;
