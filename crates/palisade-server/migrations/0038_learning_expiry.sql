-- A reconnect can report a bundle that is no longer the group head. Capture
-- the prior published bytes on replacement, including the first post-upgrade write.
CREATE TABLE palisade.group_policy_archive (
    tenant_id uuid NOT NULL, group_id uuid NOT NULL, bundle_hash bytea NOT NULL,
    version bigint NOT NULL, envelope bytea NOT NULL, published_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, group_id, bundle_hash),
    FOREIGN KEY (tenant_id, group_id) REFERENCES palisade.computer_group (tenant_id, id) ON DELETE CASCADE
);
ALTER TABLE palisade.group_policy_archive ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.group_policy_archive FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.group_policy_archive
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT ON palisade.group_policy_archive TO palisade_runtime;

CREATE FUNCTION palisade.archive_replaced_group_policy() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO palisade.group_policy_archive
        (tenant_id,group_id,bundle_hash,version,envelope,published_at)
    VALUES (OLD.tenant_id,OLD.group_id,OLD.bundle_hash,OLD.version,OLD.envelope,OLD.published_at)
    ON CONFLICT DO NOTHING;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION palisade.archive_replaced_group_policy() FROM PUBLIC;
CREATE TRIGGER archive_replaced_group_policy AFTER UPDATE ON palisade.published_policy
    FOR EACH ROW WHEN (OLD.bundle_hash IS DISTINCT FROM NEW.bundle_hash)
    EXECUTE FUNCTION palisade.archive_replaced_group_policy();

-- A proof belongs to one device in one continuous membership. Its journal
-- sequence identifies the authenticated transition even on a duplicate upload.
CREATE TABLE palisade.device_learning_expiry (
    tenant_id uuid NOT NULL, group_id uuid NOT NULL, device_id uuid NOT NULL,
    bundle_hash bytea NOT NULL CHECK (octet_length(bundle_hash) = 32),
    membership_since bigint NOT NULL, seq numeric(20,0) NOT NULL,
    PRIMARY KEY (tenant_id,group_id,bundle_hash,device_id,membership_since),
    FOREIGN KEY (tenant_id,device_id,seq) REFERENCES palisade.agent_event ON DELETE CASCADE,
    FOREIGN KEY (tenant_id,group_id) REFERENCES palisade.computer_group (tenant_id,id) ON DELETE CASCADE
);
ALTER TABLE palisade.device_learning_expiry ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.device_learning_expiry FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.device_learning_expiry
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT ON palisade.device_learning_expiry TO palisade_runtime;

-- Late arrivals revisit one signed window across its proven members.
CREATE INDEX agent_event_learning_window ON palisade.agent_event
    (tenant_id, group_id, (envelope::jsonb#>>'{policy,hash}'), event_micros)
    WHERE envelope::jsonb->>'event_type'='learning.item';
