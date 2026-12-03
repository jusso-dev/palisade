-- Keep scheduler progress independent of the group's operator-facing revision.
CREATE TABLE palisade.group_learning_daily (
    tenant_id uuid NOT NULL,
    group_id uuid NOT NULL,
    last_run_micros bigint NOT NULL,
    PRIMARY KEY (tenant_id, group_id),
    FOREIGN KEY (tenant_id, group_id) REFERENCES palisade.computer_group (tenant_id, id) ON DELETE CASCADE
);
ALTER TABLE palisade.group_learning_daily ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.group_learning_daily FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.group_learning_daily
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT, UPDATE (last_run_micros) ON palisade.group_learning_daily TO palisade_runtime;

-- Existing journal rows were present by migration time. PostgreSQL stores this
-- stable default once for those rows. Authenticated ingest supplies its sampled
-- server time, also on delayed batches; retries retain the first receipt.
ALTER TABLE palisade.agent_event ADD COLUMN received_micros bigint NOT NULL
    DEFAULT ((extract(epoch from statement_timestamp())*1000000)::bigint);
