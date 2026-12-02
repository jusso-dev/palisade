-- Keep the exact readiness evidence used to authorize a signed group promotion.
ALTER TABLE palisade.readiness_report
    ADD UNIQUE (tenant_id, group_id, id, created_at);

CREATE INDEX readiness_report_publication_idx
    ON palisade.readiness_report (tenant_id, group_id, window_until DESC, created_at DESC, id DESC)
    WHERE report ? 'publication_base_hash';

CREATE TABLE palisade.group_enforcement (
    tenant_id uuid NOT NULL,
    group_id uuid NOT NULL,
    report_id uuid NOT NULL,
    report_created_at timestamptz NOT NULL,
    version bigint NOT NULL CHECK (version > 0),
    request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    PRIMARY KEY (tenant_id, group_id, version),
    UNIQUE (tenant_id, group_id, report_id),
    FOREIGN KEY (tenant_id, group_id, report_id, report_created_at)
        REFERENCES palisade.readiness_report (tenant_id, group_id, id, created_at)
);

ALTER TABLE palisade.group_enforcement ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.group_enforcement FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.group_enforcement
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT ON palisade.group_enforcement TO palisade_runtime;
