-- Authenticated agent journal for fixed-window readiness replay. The envelope
-- retains chain evidence even for non-decision events or broken links.
CREATE TABLE palisade.agent_event (
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    -- A removed group loses access to its events. Its device sequences remain claimed.
    group_id uuid,
    seq numeric(20,0) NOT NULL CHECK (seq BETWEEN 0 AND 18446744073709551615),
    event_micros bigint NOT NULL,
    replayable boolean NOT NULL,
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    prev_hash bytea CHECK (octet_length(prev_hash) = 32),
    envelope text NOT NULL,
    PRIMARY KEY (tenant_id, device_id, seq),
    FOREIGN KEY (tenant_id, device_id) REFERENCES palisade.device (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, group_id) REFERENCES palisade.computer_group (tenant_id, id) ON DELETE SET NULL (group_id)
);
CREATE INDEX agent_event_replay_window
    ON palisade.agent_event (tenant_id, group_id, event_micros) WHERE replayable;
ALTER TABLE palisade.agent_event ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.agent_event FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.agent_event
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT ON palisade.agent_event TO palisade_runtime;
