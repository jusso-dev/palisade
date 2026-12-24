-- The server deletes events that are older than their tenant keeps them
-- (docs/architecture/console-fleet.md). `keep_event_sequence` records each deleted sequence number, so
-- an agent that sends the event again does not bring it back.
GRANT DELETE ON palisade.agent_event TO palisade_runtime;

-- Whatever the server asks for, events received in the last 90 days stay. 90 days is the longest period
-- that a check before enforcement replays.
CREATE POLICY keep_recent ON palisade.agent_event AS RESTRICTIVE FOR DELETE
    USING (received_micros < (extract(epoch FROM statement_timestamp()) * 1000000)::bigint - 90 * 86400000000::bigint);

CREATE INDEX agent_event_received_idx ON palisade.agent_event (tenant_id, device_id, received_micros);
