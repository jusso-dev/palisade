CREATE TABLE palisade.group_learning_end (
    tenant_id uuid NOT NULL,
    group_id uuid NOT NULL,
    base_hash bytea NOT NULL CHECK (octet_length(base_hash) = 32),
    version bigint NOT NULL CHECK (version > 0),
    request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    PRIMARY KEY (tenant_id, group_id, base_hash),
    UNIQUE (tenant_id, group_id, version),
    FOREIGN KEY (tenant_id, group_id) REFERENCES palisade.computer_group (tenant_id, id)
);

ALTER TABLE palisade.group_learning_end ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.group_learning_end FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.group_learning_end
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT ON palisade.group_learning_end TO palisade_runtime;
