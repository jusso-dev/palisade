-- Management state that does not fit one document per object (ADR 0023):
-- files, the webhook delivery queue and the elevation event log.
--
-- Contents are encrypted like `mgmt_object.sealed`, under the key named in
-- `kek`, so that a key rotation finds the rows it must encrypt again.

-- Files that belong to a management object: evidence packs, and the input
-- and result of an export job.
CREATE TABLE palisade.mgmt_blob (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    kind text NOT NULL CHECK (kind ~ '^[a-z0-9_.]{1,64}$'),
    key text NOT NULL CHECK (octet_length(key) BETWEEN 1 AND 128),
    sealed bytea NOT NULL,
    kek text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    -- When the server may delete it, in unix seconds.
    expires_at bigint NOT NULL,
    CONSTRAINT mgmt_blob_pkey PRIMARY KEY (tenant_id, kind, key)
);
CREATE INDEX mgmt_blob_expires_idx ON palisade.mgmt_blob (expires_at);

CREATE TRIGGER mgmt_blob_keep_tenant BEFORE UPDATE ON palisade.mgmt_blob
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();
ALTER TABLE palisade.mgmt_blob ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.mgmt_blob FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.mgmt_blob
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.mgmt_blob TO palisade_runtime;

-- Outbound webhook deliveries: the queue and its log.
CREATE TABLE palisade.webhook_delivery (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    id uuid NOT NULL,
    -- The order deliveries were queued in.
    position bigint GENERATED ALWAYS AS IDENTITY,
    webhook_id text NOT NULL,
    status text NOT NULL
        CHECK (status IN ('pending', 'in_flight', 'succeeded', 'failed', 'dead_lettered')),
    test boolean NOT NULL DEFAULT false,
    created_at bigint NOT NULL,
    next_attempt_at bigint NOT NULL,
    -- Which claim holds the delivery, and until when. The database's clock
    -- decides, so servers whose clocks differ still agree.
    lease uuid,
    leased_until timestamptz,
    sealed bytea NOT NULL,
    kek text NOT NULL,
    CONSTRAINT webhook_delivery_pkey PRIMARY KEY (tenant_id, id),
    CONSTRAINT webhook_delivery_lease CHECK (
        (status = 'in_flight') = (lease IS NOT NULL)
        AND (lease IS NULL) = (leased_until IS NULL)
    )
);
CREATE INDEX webhook_delivery_due_idx ON palisade.webhook_delivery (position)
    WHERE status IN ('pending', 'in_flight');
CREATE INDEX webhook_delivery_open_idx
    ON palisade.webhook_delivery (tenant_id, webhook_id, position)
    WHERE status IN ('pending', 'in_flight') AND NOT test;
CREATE INDEX webhook_delivery_log_idx
    ON palisade.webhook_delivery (tenant_id, webhook_id, position DESC);
CREATE INDEX webhook_delivery_created_idx ON palisade.webhook_delivery (created_at);

CREATE TRIGGER webhook_delivery_keep_tenant BEFORE UPDATE ON palisade.webhook_delivery
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();
ALTER TABLE palisade.webhook_delivery ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.webhook_delivery FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.webhook_delivery
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.webhook_delivery TO palisade_runtime;

-- The head of each tenant's elevation event chain. Whoever appends holds
-- this row's lock, so two servers never continue the chain from one event.
CREATE TABLE palisade.elevation_log (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    next_seq bigint NOT NULL DEFAULT 1 CHECK (next_seq > 0),
    head_hash text NOT NULL,
    -- The last event that retention removed; verification starts after it.
    anchor_seq bigint NOT NULL DEFAULT 0 CHECK (anchor_seq >= 0),
    anchor_hash text NOT NULL,
    retention_days integer NOT NULL DEFAULT 365 CHECK (retention_days BETWEEN 365 AND 3650),
    -- Every retention run that removed events.
    drops json NOT NULL DEFAULT '[]',
    -- The key that pseudonymises anonymous events, encrypted.
    sealed bytea,
    kek text,
    CONSTRAINT elevation_log_pkey PRIMARY KEY (tenant_id),
    CONSTRAINT elevation_log_anchor CHECK (anchor_seq < next_seq),
    CONSTRAINT elevation_log_key CHECK ((sealed IS NULL) = (kek IS NULL))
);

CREATE TRIGGER elevation_log_keep_tenant BEFORE UPDATE ON palisade.elevation_log
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();
ALTER TABLE palisade.elevation_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.elevation_log FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.elevation_log
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT, UPDATE ON palisade.elevation_log TO palisade_runtime;

CREATE TABLE palisade.elevation_event (
    tenant_id uuid NOT NULL REFERENCES palisade.elevation_log (tenant_id),
    seq bigint NOT NULL CHECK (seq > 0),
    received_at bigint NOT NULL,
    -- The time the event says it happened.
    ts bigint NOT NULL,
    -- `YYYY-MM` of `received_at`. Retention removes whole months.
    month text NOT NULL,
    prev_hash text NOT NULL,
    hash text NOT NULL,
    sealed bytea NOT NULL,
    kek text NOT NULL,
    CONSTRAINT elevation_event_pkey PRIMARY KEY (tenant_id, seq)
);
CREATE INDEX elevation_event_ts_idx ON palisade.elevation_event (tenant_id, ts);

-- The log is append-only. Only the encryption of an event may change (a key
-- rotation), and only events up to the recorded anchor may be removed.
CREATE FUNCTION palisade.elevation_event_guard() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF (NEW.tenant_id, NEW.seq, NEW.received_at, NEW.ts, NEW.month, NEW.prev_hash, NEW.hash)
            IS DISTINCT FROM
            (OLD.tenant_id, OLD.seq, OLD.received_at, OLD.ts, OLD.month, OLD.prev_hash, OLD.hash)
        THEN
            RAISE EXCEPTION 'palisade.elevation_event is append-only';
        END IF;
        RETURN NEW;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM palisade.elevation_log l
        WHERE l.tenant_id = OLD.tenant_id AND l.anchor_seq >= OLD.seq
    ) THEN
        RAISE EXCEPTION 'palisade.elevation_event is append-only; only retention removes events';
    END IF;
    RETURN OLD;
END
$$;
CREATE TRIGGER elevation_event_guard BEFORE UPDATE OR DELETE ON palisade.elevation_event
    FOR EACH ROW EXECUTE FUNCTION palisade.elevation_event_guard();

ALTER TABLE palisade.elevation_event ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.elevation_event FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.elevation_event
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.elevation_event TO palisade_runtime;
