-- Current inventory presence (#76). Each enrolled, unrevoked device contributes one
-- vote per distinct hash in its completed inventory, regardless of path aliases.
CREATE TABLE palisade.inventory_presence_member (
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    group_id uuid NOT NULL,
    sha256 bytea NOT NULL CHECK (octet_length(sha256) = 32),
    PRIMARY KEY (tenant_id, device_id, group_id, sha256),
    FOREIGN KEY (tenant_id, group_id) REFERENCES palisade.computer_group (tenant_id, id)
);

CREATE TABLE palisade.inventory_presence_rank (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    group_id uuid,
    sha256 bytea NOT NULL CHECK (octet_length(sha256) = 32),
    devices_present bigint NOT NULL CHECK (devices_present >= 0),
    -- NULL denotes the tenant total.
    UNIQUE NULLS NOT DISTINCT (tenant_id, group_id, sha256),
    FOREIGN KEY (tenant_id, group_id) REFERENCES palisade.computer_group (tenant_id, id)
);

CREATE INDEX inventory_presence_top_tenant_idx ON palisade.inventory_presence_rank
    (tenant_id, devices_present DESC, sha256) WHERE group_id IS NULL AND devices_present > 0;
CREATE INDEX inventory_presence_top_group_idx ON palisade.inventory_presence_rank
    (tenant_id, group_id, devices_present DESC, sha256) WHERE group_id IS NOT NULL AND devices_present > 0;
CREATE INDEX device_inventory_file_live_hash_idx ON palisade.device_inventory_file
    (tenant_id, device_id, generation, sha256) WHERE removed_at IS NULL;

ALTER TABLE palisade.inventory_presence_member ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.inventory_presence_member FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.inventory_presence_member
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
CREATE TRIGGER inventory_presence_member_keep_tenant BEFORE UPDATE ON palisade.inventory_presence_member
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();

ALTER TABLE palisade.inventory_presence_rank ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.inventory_presence_rank FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.inventory_presence_rank
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
CREATE TRIGGER inventory_presence_rank_keep_tenant BEFORE UPDATE ON palisade.inventory_presence_rank
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();
GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.inventory_presence_member,
    palisade.inventory_presence_rank TO palisade_runtime;

-- File deltas pass the affected hashes. Snapshot activation, revocation and group
-- changes reconcile a single device's complete set. These changes commit atomically
-- with the source write. Serializing tally writers per tenant prevents concurrent
-- changes on different devices from taking shared hash counters in opposite order.
CREATE FUNCTION palisade.sync_inventory_presence(t uuid, d uuid, hashes bytea[]) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM 1 FROM palisade.tenant WHERE id = t FOR NO KEY UPDATE;
    WITH wanted AS MATERIALIZED (
        SELECT DISTINCT f.sha256, dev.group_id
        FROM palisade.device AS dev
        JOIN palisade.device_inventory_state AS s
          ON (s.tenant_id, s.device_id) = (dev.tenant_id, dev.id) AND s.complete
        JOIN palisade.device_inventory_file AS f
          ON (f.tenant_id, f.device_id, f.generation) = (s.tenant_id, s.device_id, s.active_generation)
        WHERE dev.tenant_id = t AND dev.id = d AND NOT dev.revoked
          AND f.removed_at IS NULL AND (hashes IS NULL OR f.sha256 = ANY(hashes))
    ), removed AS (
        DELETE FROM palisade.inventory_presence_member AS m
        WHERE m.tenant_id = t AND m.device_id = d AND (hashes IS NULL OR m.sha256 = ANY(hashes))
          AND NOT EXISTS (SELECT 1 FROM wanted w WHERE (w.group_id, w.sha256) = (m.group_id, m.sha256))
        RETURNING m.group_id, m.sha256
    ), added AS (
        INSERT INTO palisade.inventory_presence_member (tenant_id, device_id, group_id, sha256)
        SELECT t, d, group_id, sha256 FROM wanted ON CONFLICT DO NOTHING
        RETURNING group_id, sha256
    ), delta AS MATERIALIZED (
        SELECT group_id, sha256, sum(n)::bigint AS n
        FROM (SELECT group_id, sha256, 1 AS n FROM added
              UNION ALL SELECT group_id, sha256, -1 FROM removed) AS changes
        GROUP BY GROUPING SETS ((group_id, sha256), (sha256)) HAVING sum(n) <> 0
    ), expired AS (
        DELETE FROM palisade.inventory_presence_rank AS r USING delta
        WHERE r.devices_present = -delta.n AND r.tenant_id = t AND r.sha256 = delta.sha256
          AND r.group_id IS NOT DISTINCT FROM delta.group_id
    ), decreased AS (
        UPDATE palisade.inventory_presence_rank AS r SET devices_present = r.devices_present + delta.n
        FROM delta WHERE delta.n < 0 AND r.devices_present > -delta.n AND r.tenant_id = t AND r.sha256 = delta.sha256
          AND r.group_id IS NOT DISTINCT FROM delta.group_id
    )
    INSERT INTO palisade.inventory_presence_rank AS r (tenant_id, group_id, sha256, devices_present)
    SELECT t, group_id, sha256, n FROM delta WHERE n > 0
    ON CONFLICT (tenant_id, group_id, sha256)
    DO UPDATE SET devices_present = r.devices_present + EXCLUDED.devices_present;
END;
$$;

CREATE FUNCTION palisade.inventory_presence_file_changed() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    previous_hash bytea;
    current_hash bytea;
    src palisade.device_inventory_file;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        src := OLD;
        IF OLD.removed_at IS NULL THEN previous_hash := OLD.sha256; END IF;
    END IF;
    IF TG_OP <> 'DELETE' THEN
        src := NEW;
        IF NEW.removed_at IS NULL THEN current_hash := NEW.sha256; END IF;
    END IF;
    IF previous_hash IS DISTINCT FROM current_hash AND EXISTS (
        SELECT 1 FROM palisade.device_inventory_state
        WHERE tenant_id = src.tenant_id AND device_id = src.device_id
          AND complete AND active_generation = src.generation
    ) THEN
        PERFORM palisade.sync_inventory_presence(src.tenant_id, src.device_id, ARRAY[previous_hash, current_hash]);
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER inventory_presence_file_changed AFTER INSERT OR UPDATE OR DELETE
    ON palisade.device_inventory_file FOR EACH ROW EXECUTE FUNCTION palisade.inventory_presence_file_changed();

CREATE FUNCTION palisade.inventory_presence_state_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM palisade.sync_inventory_presence(OLD.tenant_id, OLD.device_id, NULL);
    ELSIF TG_OP = 'INSERT' THEN
        IF NEW.complete THEN PERFORM palisade.sync_inventory_presence(NEW.tenant_id, NEW.device_id, NULL); END IF;
    ELSIF (OLD.active_generation, OLD.complete) IS DISTINCT FROM (NEW.active_generation, NEW.complete) THEN
        PERFORM palisade.sync_inventory_presence(NEW.tenant_id, NEW.device_id, NULL);
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER inventory_presence_state_changed AFTER INSERT OR DELETE OR UPDATE OF active_generation, complete
    ON palisade.device_inventory_state FOR EACH ROW
    EXECUTE FUNCTION palisade.inventory_presence_state_changed();

CREATE FUNCTION palisade.inventory_presence_device_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM palisade.sync_inventory_presence(OLD.tenant_id, OLD.id, NULL);
    ELSIF TG_OP = 'INSERT' OR (OLD.group_id, OLD.revoked) IS DISTINCT FROM (NEW.group_id, NEW.revoked) THEN
        PERFORM palisade.sync_inventory_presence(NEW.tenant_id, NEW.id, NULL);
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER inventory_presence_device_changed AFTER INSERT OR UPDATE OF group_id, revoked OR DELETE
    ON palisade.device FOR EACH ROW EXECUTE FUNCTION palisade.inventory_presence_device_changed();

-- Existing inventories predate these triggers. Only the migrating owner can enumerate
-- tenant IDs during this transaction; each backfill runs with normal tenant RLS.
-- This one-time join consumes the whole scoped inventory. Before autovacuum
-- has collected statistics, nested loops can repeatedly scan every active device.
SET LOCAL enable_nestloop = off;
CREATE POLICY prevalence_migration_list ON palisade.tenant FOR SELECT TO CURRENT_USER USING (true);
DO $$
DECLARE t uuid;
BEGIN
    FOR t IN SELECT id FROM palisade.tenant LOOP
        PERFORM set_config('palisade.tenant_ids', ARRAY[t]::text, true);
        INSERT INTO palisade.inventory_presence_member (tenant_id, device_id, group_id, sha256)
        SELECT DISTINCT t, dev.id, dev.group_id, f.sha256 FROM palisade.device dev
        JOIN palisade.device_inventory_state s
          ON (s.tenant_id, s.device_id) = (dev.tenant_id, dev.id) AND s.complete
        JOIN palisade.device_inventory_file f
          ON (f.tenant_id, f.device_id, f.generation) = (s.tenant_id, s.device_id, s.active_generation)
        WHERE dev.tenant_id = t AND NOT dev.revoked AND f.removed_at IS NULL;
        INSERT INTO palisade.inventory_presence_rank (tenant_id, group_id, sha256, devices_present)
        SELECT t, group_id, sha256, count(*) FROM palisade.inventory_presence_member WHERE tenant_id = t
        GROUP BY GROUPING SETS ((group_id, sha256), (sha256));
    END LOOP;
    PERFORM set_config('palisade.tenant_ids', '{}', true);
END;
$$;
DROP POLICY prevalence_migration_list ON palisade.tenant;
