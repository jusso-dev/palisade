-- Production persistence for scoped learning windows (#70) and application
-- captures & edit audit trails (#72). Every table enforces tenant RLS.
CREATE TABLE palisade.learning_window (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    id uuid NOT NULL,
    status text NOT NULL CHECK (status IN ('armed', 'active', 'ended')),
    group_id uuid,
    created_at bigint NOT NULL,
    window_json jsonb NOT NULL,
    report_json jsonb,
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX learning_window_tenant_created
    ON palisade.learning_window (tenant_id, created_at DESC, id DESC);
CREATE INDEX learning_window_tenant_group
    ON palisade.learning_window (tenant_id, group_id)
    WHERE group_id IS NOT NULL;

CREATE TABLE palisade.application_capture (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    application_id uuid NOT NULL,
    capture_json jsonb NOT NULL,
    signer_key_sha256 text,
    updated_at bigint NOT NULL,
    PRIMARY KEY (tenant_id, application_id)
);

CREATE TABLE palisade.application_edit_audit (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    application_id uuid NOT NULL,
    entry_json jsonb NOT NULL
);
CREATE INDEX application_edit_audit_app
    ON palisade.application_edit_audit (tenant_id, application_id, sequence);

ALTER TABLE palisade.learning_window ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.learning_window FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.learning_window
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

ALTER TABLE palisade.application_capture ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.application_capture FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.application_capture
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

ALTER TABLE palisade.application_edit_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.application_edit_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.application_edit_audit
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));

GRANT SELECT, INSERT, UPDATE ON palisade.learning_window TO palisade_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.application_capture TO palisade_runtime;
GRANT SELECT, INSERT ON palisade.application_edit_audit TO palisade_runtime;
