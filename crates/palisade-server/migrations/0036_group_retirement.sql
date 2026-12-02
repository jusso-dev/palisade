-- One immutable review document and its lifecycle audit. Publication is separate.
CREATE TABLE palisade.group_retirement (
    tenant_id uuid NOT NULL,
    group_id uuid NOT NULL,
    id uuid NOT NULL,
    request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    PRIMARY KEY (tenant_id, group_id, id),
    FOREIGN KEY (tenant_id, group_id) REFERENCES palisade.computer_group (tenant_id, id)
);
ALTER TABLE palisade.group_retirement ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.group_retirement FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.group_retirement
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT ON palisade.group_retirement TO palisade_runtime;

-- Publication and membership already participate in the authored review fence.
-- Counter inserts must commit before review reads them, or after the draft commits.
CREATE TRIGGER retirement_hits AFTER INSERT ON palisade.rule_hit_report
    REFERENCING NEW TABLE AS changed FOR EACH STATEMENT
    EXECUTE FUNCTION palisade.fence_authored_review_batch();
