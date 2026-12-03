-- Existing devices have no durable group-change history. New enrollments start
-- in their first group. A move or reactivation starts a fresh evidence period.
ALTER TABLE palisade.device ADD COLUMN counter_group_since bigint
    DEFAULT ((EXTRACT(EPOCH FROM statement_timestamp()) * 1000000)::bigint);
ALTER TABLE palisade.device ALTER COLUMN counter_group_since DROP DEFAULT;

CREATE FUNCTION palisade.start_counter_membership() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.counter_group_since := GREATEST(
        (EXTRACT(EPOCH FROM clock_timestamp()) * 1000000)::bigint,
        OLD.counter_group_since + 1
    );
    RETURN NEW;
END;
$$;
CREATE TRIGGER device_counter_membership BEFORE UPDATE OF group_id, revoked ON palisade.device
    FOR EACH ROW WHEN (NEW.group_id IS DISTINCT FROM OLD.group_id OR NEW.revoked IS DISTINCT FROM OLD.revoked)
    EXECUTE FUNCTION palisade.start_counter_membership();

-- Keep the membership at authenticated ingestion, including across device moves.
CREATE TABLE palisade.rule_hit_report (
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    group_id uuid NOT NULL,
    membership_since bigint,
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    report jsonb NOT NULL CHECK (jsonb_typeof(report) = 'object'),
    PRIMARY KEY (tenant_id, device_id, digest),
    FOREIGN KEY (tenant_id, device_id) REFERENCES palisade.device (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, group_id) REFERENCES palisade.computer_group (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX rule_hit_report_group ON palisade.rule_hit_report (tenant_id, group_id);
ALTER TABLE palisade.rule_hit_report ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.rule_hit_report FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.rule_hit_report
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT ON palisade.rule_hit_report TO palisade_runtime;
