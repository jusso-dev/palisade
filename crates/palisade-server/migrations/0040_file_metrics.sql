-- Scope historical observations by the device membership at ingestion. Period 0
-- is the initial enrolment; -1 is tenant-only evidence with unknown membership.
CREATE TABLE palisade.file_metric_device (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant(id),
    sha256 bytea NOT NULL CHECK (octet_length(sha256)=32),
    device_id uuid NOT NULL, period bigint NOT NULL,
    first_micros bigint, last_micros bigint NOT NULL, last_run bigint, legacy_seen_by bigint,
    PRIMARY KEY (tenant_id,sha256,device_id,period)
);
CREATE TABLE palisade.file_metric_user (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant(id),
    sha256 bytea NOT NULL, device_id uuid NOT NULL, period bigint NOT NULL,
    user_hash bytea NOT NULL,
    PRIMARY KEY (tenant_id,sha256,device_id,period,user_hash)
);
CREATE TABLE palisade.file_execution_day (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant(id),
    sha256 bytea NOT NULL, day_number bigint NOT NULL, device_id uuid NOT NULL, period bigint NOT NULL,
    runs numeric NOT NULL, earliest_run bigint NOT NULL, latest_run bigint NOT NULL,
    PRIMARY KEY (tenant_id,sha256,day_number,device_id,period)
);

-- Keep claimed sequence numbers when raw retention removes an envelope.
-- A sparse bitmap costs at most one fixed-size row per 1024 purged sequences.
CREATE TABLE palisade.retired_event_sequence (
    tenant_id uuid NOT NULL, device_id uuid NOT NULL, block bigint NOT NULL, claimed bit(1024) NOT NULL,
    PRIMARY KEY (tenant_id,device_id,block),
    FOREIGN KEY (tenant_id,device_id) REFERENCES palisade.device(tenant_id,id) ON DELETE CASCADE
);

DO $$
DECLARE tab text;
BEGIN
    FOREACH tab IN ARRAY ARRAY['file_metric_device','file_metric_user','file_execution_day','retired_event_sequence'] LOOP
        EXECUTE format('ALTER TABLE palisade.%I ENABLE ROW LEVEL SECURITY',tab);
        EXECUTE format('ALTER TABLE palisade.%I FORCE ROW LEVEL SECURITY',tab);
        EXECUTE format('CREATE POLICY tenant_scope ON palisade.%I USING (tenant_id = ANY (palisade.current_tenant_ids())) WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()))',tab);
        EXECUTE format('CREATE TRIGGER keep_tenant BEFORE UPDATE ON palisade.%I FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant()',tab);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE ON palisade.%I TO palisade_runtime',tab);
    END LOOP;
END;
$$;

CREATE FUNCTION palisade.keep_event_sequence() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- Match authenticated ingest's device lock. A retired device needs no
    -- receipt for its cascading journal delete.
    PERFORM FROM palisade.device WHERE tenant_id=OLD.tenant_id AND id=OLD.device_id FOR UPDATE;
    IF FOUND THEN
        INSERT INTO palisade.retired_event_sequence AS r VALUES
            (OLD.tenant_id,OLD.device_id,div(OLD.seq,1024)::bigint,
             set_bit(B'0'::bit(1024),mod(OLD.seq,1024)::integer,1))
        ON CONFLICT (tenant_id,device_id,block) DO UPDATE SET claimed=r.claimed | EXCLUDED.claimed;
    END IF;
    RETURN OLD;
END;
$$;
CREATE TRIGGER keep_event_sequence BEFORE DELETE ON palisade.agent_event
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_event_sequence();

-- Dated copies come from completed direct inventory or an explicit repository
-- first_seen. The device row is already locked by the authenticated writer.
CREATE FUNCTION palisade.observe_file(t uuid,d uuid,h bytea,period bigint,first_at bigint,last_at bigint)
RETURNS void LANGUAGE sql AS $$
    INSERT INTO palisade.file_metric_device AS m (tenant_id,sha256,device_id,period,first_micros,last_micros)
    VALUES (t,h,d,period,first_at,last_at)
    ON CONFLICT (tenant_id,sha256,device_id,period) DO UPDATE SET
        first_micros=least(m.first_micros,EXCLUDED.first_micros),last_micros=greatest(m.last_micros,EXCLUDED.last_micros);
$$;

-- Complete UTC days use compact counters. Only the two rolling cutoffs and
-- the current partial day need individual indexed journal observations.
ALTER TABLE palisade.agent_event
    ADD COLUMN metric_hash bytea, ADD COLUMN metric_first bigint, ADD COLUMN metric_last bigint,
    ADD COLUMN metric_runs numeric, ADD COLUMN metric_user bytea, ADD COLUMN metric_period bigint;
CREATE INDEX agent_event_file_edges ON palisade.agent_event (tenant_id,metric_hash,device_id,metric_period,metric_last)
    INCLUDE (metric_runs) WHERE metric_runs > 0;
CREATE INDEX inventory_member_hash ON palisade.inventory_presence_member (tenant_id,sha256,group_id,device_id);
CREATE INDEX device_file_metric_active ON palisade.device (tenant_id,coalesce(last_seen,enrolled_at),group_id)
    WHERE NOT revoked;

-- One decoder for both the authenticated batch and the retained journal.
-- Only successful decisions prove execution (including a permitted module load).
CREATE FUNCTION palisade.file_decision_metric(t uuid,raw text,event_at bigint,membership bigint,as_of bigint)
RETURNS TABLE (hash bytea,first_at bigint,last_at bigint,runs numeric,user_hash bytea,period bigint)
LANGUAGE sql STABLE AS $$
    WITH event AS MATERIALIZED (SELECT raw::jsonb AS j),
    dated AS (
        SELECT j,coalesce((extract(epoch FROM (j#>>'{aggregate,first_seen}')::timestamptz)*1000000)::bigint,event_at) AS first_at,
                 coalesce((extract(epoch FROM (j#>>'{aggregate,last_seen}')::timestamptz)*1000000)::bigint,event_at) AS last_at
        FROM event WHERE j->>'event_type' IN ('exec.decision','library.decision','driver.decision',
                'script.decision','installer.decision','packaged_app.decision')
                AND j#>>'{file,hashes,sha256}' IS NOT NULL AND j->>'mode' IS DISTINCT FROM 'simulate'
                AND j#>>'{labels,discovery.source}' IS DISTINCT FROM 'forwarded'
                AND j#>>'{source,kind}' IS DISTINCT FROM 'third_party'
    )
    SELECT decode(j#>>'{file,hashes,sha256}','hex'), first_at,last_at,
        CASE WHEN j->>'outcome' IN ('allowed','audited','elevated') THEN coalesce((j#>>'{aggregate,count}')::numeric,1) ELSE 0 END,
        sha256(uuid_send(t) || convert_to(translate(j#>>'{user,sid}','ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz'),'UTF8')),
        CASE WHEN membership>0 AND first_at<membership THEN -1 ELSE membership END
    FROM dated WHERE first_at<=last_at AND last_at<=as_of;
$$;

CREATE FUNCTION palisade.collect_file_decision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO palisade.file_metric_device AS m (tenant_id,sha256,device_id,period,first_micros,last_micros,last_run) VALUES
        (NEW.tenant_id, NEW.metric_hash, NEW.device_id, NEW.metric_period,
         NEW.metric_first, NEW.metric_last, CASE WHEN NEW.metric_runs>0 THEN NEW.metric_last END)
    ON CONFLICT (tenant_id,sha256,device_id,period) DO UPDATE SET
        first_micros=least(m.first_micros,EXCLUDED.first_micros),
        last_micros=greatest(m.last_micros,EXCLUDED.last_micros),
        last_run=greatest(m.last_run,EXCLUDED.last_run);
    IF NEW.metric_runs>0 THEN
        INSERT INTO palisade.file_execution_day AS b VALUES
            (NEW.tenant_id, NEW.metric_hash, floor(NEW.metric_last::numeric/86400000000),
             NEW.device_id, NEW.metric_period, NEW.metric_runs, NEW.metric_last, NEW.metric_last)
        ON CONFLICT (tenant_id,sha256,day_number,device_id,period) DO UPDATE SET
            runs=b.runs+EXCLUDED.runs, earliest_run=least(b.earliest_run,EXCLUDED.earliest_run),
            latest_run=greatest(b.latest_run,EXCLUDED.latest_run);
        IF NEW.metric_user IS NOT NULL THEN
            INSERT INTO palisade.file_metric_user VALUES
                (NEW.tenant_id, NEW.metric_hash, NEW.device_id, NEW.metric_period, NEW.metric_user)
            ON CONFLICT DO NOTHING;
        END IF;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER collect_file_decision AFTER INSERT ON palisade.agent_event
    FOR EACH ROW WHEN (NEW.metric_hash IS NOT NULL) EXECUTE FUNCTION palisade.collect_file_decision();

-- Populate the same projection for retained authenticated decisions. Source
-- membership for legacy repository/inventory observations was never recorded.
CREATE TRIGGER backfill_file_decision AFTER UPDATE OF metric_hash ON palisade.agent_event
    FOR EACH ROW WHEN (NEW.metric_hash IS NOT NULL) EXECUTE FUNCTION palisade.collect_file_decision();
CREATE POLICY file_metric_migration_list ON palisade.tenant FOR SELECT TO CURRENT_USER USING (true);
DO $$
DECLARE t uuid;
BEGIN
    FOR t IN SELECT id FROM palisade.tenant LOOP
        PERFORM set_config('palisade.tenant_ids', ARRAY[t]::text, true);
        WITH facts AS (
            SELECT e.device_id,e.seq,m.* FROM palisade.agent_event e JOIN palisade.device d
              ON (d.tenant_id,d.id)=(e.tenant_id,e.device_id)
            CROSS JOIN LATERAL palisade.file_decision_metric(t,e.envelope,e.event_micros,
                CASE WHEN e.group_id=d.group_id THEN coalesce(d.counter_group_since,0) ELSE -1 END,
                (extract(epoch FROM now())*1000000)::bigint) m
            WHERE e.tenant_id=t
        )
        UPDATE palisade.agent_event a SET metric_hash=f.hash,metric_first=f.first_at,metric_last=f.last_at,
            metric_runs=f.runs,metric_user=f.user_hash,metric_period=f.period
        FROM facts f WHERE a.tenant_id=t AND (a.device_id,a.seq)=(f.device_id,f.seq);

        -- Old inventory rows retain their latest observation. They cannot date
        -- the first sighting. A repository observation can explicitly supply it.
        INSERT INTO palisade.file_metric_device AS m
        SELECT t,sha256,device_id,CASE WHEN d.id IS NOT NULL AND d.counter_group_since IS NULL THEN 0 ELSE -1 END,
            min(first_at),max(last_at),NULL::bigint,min(last_at) FILTER (WHERE first_at IS NULL) FROM (
            SELECT f.sha256,f.device_id,NULL::bigint AS first_at,
                (extract(epoch FROM f.observed_at)*1000000)::bigint AS last_at
            FROM palisade.device_inventory_file f JOIN palisade.device_inventory_state s
                ON (s.tenant_id,s.device_id,s.active_generation)=(f.tenant_id,f.device_id,f.generation)
            WHERE f.tenant_id=t AND s.complete AND f.directly_reported AND f.observed_at<=now()
            UNION ALL
            SELECT p.sha256,p.device_id,p.since_micros,p.since_micros FROM palisade.propagation_presence p
            WHERE p.tenant_id=t AND p.since_micros IS NOT NULL
            UNION ALL
            -- The timestamp is canonical ASCII. Escape literal backslashes and NUL in unrelated path/owner text before the PostgreSQL JSON cast.
            SELECT o.sha256,o.device_id,obs.at,obs.at FROM palisade.file_observation o
            CROSS JOIN LATERAL (SELECT (extract(epoch FROM (replace(replace(o.observation,$str$\\$str$,$str$\\b$str$),$str$\u0000$str$,$str$\\z$str$)::jsonb->>'first_seen')::timestamptz)*1000000)::bigint AS at) obs
            WHERE o.tenant_id=t AND obs.at<=(extract(epoch FROM now())*1000000)::bigint
        ) dated LEFT JOIN palisade.device d ON d.tenant_id=t AND d.id=dated.device_id
        GROUP BY sha256,device_id,d.id,d.counter_group_since
        ON CONFLICT (tenant_id,sha256,device_id,period) DO UPDATE SET
            first_micros=least(m.first_micros,EXCLUDED.first_micros),last_micros=greatest(m.last_micros,EXCLUDED.last_micros),
            legacy_seen_by=least(m.legacy_seen_by,EXCLUDED.legacy_seen_by);
    END LOOP;
    PERFORM set_config('palisade.tenant_ids','{}',true);
END;
$$;
DROP POLICY file_metric_migration_list ON palisade.tenant;
DROP TRIGGER backfill_file_decision ON palisade.agent_event;
