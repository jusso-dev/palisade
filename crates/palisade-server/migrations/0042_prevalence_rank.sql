-- A device contributes one vote per attributed inventory target in its current
-- group. Keeping its previous set lets metadata replacements, deletes and group
-- moves retract precisely those votes, even when several hashes matched.
CREATE TABLE palisade.prevalence_device_targets (
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    group_id uuid NOT NULL,
    targets jsonb[] NOT NULL,
    PRIMARY KEY (tenant_id, device_id),
    FOREIGN KEY (tenant_id, group_id) REFERENCES palisade.computer_group (tenant_id, id)
);
CREATE TABLE palisade.prevalence_rank (
    tenant_id uuid NOT NULL REFERENCES palisade.tenant (id),
    group_id uuid,
    target jsonb NOT NULL,
    -- Product names have no small indexable length limit. Use the digest for
    -- bounded index lookups and the full value for equality and display.
    target_hash bytea NOT NULL,
    devices bigint NOT NULL CHECK (devices > 0),
    UNIQUE NULLS NOT DISTINCT (tenant_id, target_hash, group_id),
    FOREIGN KEY (tenant_id, group_id) REFERENCES palisade.computer_group (tenant_id, id)
);
CREATE INDEX prevalence_rank_top ON palisade.prevalence_rank
    (tenant_id, (target->>0), group_id, devices DESC, ((target->>1) COLLATE "C"));

ALTER TABLE palisade.prevalence_device_targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.prevalence_device_targets FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.prevalence_device_targets
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
ALTER TABLE palisade.prevalence_rank ENABLE ROW LEVEL SECURITY;
ALTER TABLE palisade.prevalence_rank FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON palisade.prevalence_rank
    USING (tenant_id = ANY (palisade.current_tenant_ids()))
    WITH CHECK (tenant_id = ANY (palisade.current_tenant_ids()));
CREATE TRIGGER prevalence_device_keep_tenant BEFORE UPDATE ON palisade.prevalence_device_targets
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();
CREATE TRIGGER prevalence_rank_keep_tenant BEFORE UPDATE ON palisade.prevalence_rank
    FOR EACH ROW EXECUTE FUNCTION palisade.keep_tenant();
GRANT SELECT, INSERT, UPDATE, DELETE ON palisade.prevalence_device_targets,
    palisade.prevalence_rank TO palisade_runtime;

CREATE FUNCTION palisade.current_prevalence_targets(t uuid, ids uuid[])
RETURNS TABLE(device_id uuid, group_id uuid, targets jsonb[]) LANGUAGE sql STABLE AS $$
    SELECT m.device_id, m.group_id, array_agg(DISTINCT v.target ORDER BY v.target)
    FROM palisade.inventory_presence_member m
    LEFT JOIN palisade.file_identity i ON (i.tenant_id,i.sha256)=(m.tenant_id,m.sha256)
    LEFT JOIN palisade.application_member a ON (a.tenant_id,a.sha256)=(m.tenant_id,m.sha256)
    CROSS JOIN LATERAL (VALUES
        (CASE WHEN a.application_id IS NOT NULL THEN jsonb_build_array('application',a.application_id) END),
        (CASE WHEN (i.prevalence).leaf IS NOT NULL THEN jsonb_build_array('leaf',(i.prevalence).leaf) END),
        (CASE WHEN (i.prevalence).pca IS NOT NULL THEN jsonb_build_array('pca',(i.prevalence).pca) END),
        (CASE WHEN (i.prevalence).leaf IS NOT NULL AND (i.prevalence).product IS NOT NULL
              THEN jsonb_build_array('leaf_product',(i.prevalence).leaf,(i.prevalence).product) END),
        (CASE WHEN (i.prevalence).pca IS NOT NULL AND (i.prevalence).product IS NOT NULL
              THEN jsonb_build_array('pca_product',(i.prevalence).pca,(i.prevalence).product) END)
    ) AS v(target)
    WHERE m.tenant_id=t AND (ids IS NULL OR m.device_id=ANY(ids)) AND v.target IS NOT NULL
    GROUP BY m.device_id,m.group_id
$$;

-- The previous migrations already projected completed, nonrevoked inventory.
-- Backfill set-wise before installing the incremental rank trigger. A fresh
-- upgrade may have built these source tables before autovacuum collected stats.
ANALYZE palisade.inventory_presence_member, palisade.file_identity, palisade.application_member;
SET LOCAL enable_nestloop = off;
CREATE POLICY prevalence_migration_list ON palisade.tenant FOR SELECT TO CURRENT_USER USING (true);
DO $$
DECLARE t uuid;
BEGIN
    FOR t IN SELECT id FROM palisade.tenant LOOP
        PERFORM set_config('palisade.tenant_ids', ARRAY[t]::text, true);
        INSERT INTO palisade.prevalence_device_targets
        SELECT t,d.* FROM palisade.current_prevalence_targets(t,NULL) d;
        INSERT INTO palisade.prevalence_rank (tenant_id,group_id,target,target_hash,devices)
        SELECT t,group_id,target,sha256(convert_to(target::text,'UTF8')),count(*)
        FROM palisade.prevalence_device_targets CROSS JOIN LATERAL unnest(targets) AS u(target)
        WHERE tenant_id=t GROUP BY GROUPING SETS ((group_id,target),(target));
    END LOOP;
    PERFORM set_config('palisade.tenant_ids','{}',true);
END;
$$;
DROP POLICY prevalence_migration_list ON palisade.tenant;
ANALYZE palisade.prevalence_device_targets, palisade.prevalence_rank;

CREATE FUNCTION palisade.prevalence_votes_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    WITH changes AS (
        SELECT NEW.group_id, unnest(NEW.targets) AS target, 1 AS n
        UNION ALL SELECT OLD.group_id, unnest(OLD.targets), -1
    ), delta AS (
        SELECT group_id,target,sha256(convert_to(target::text,'UTF8')) AS target_hash,sum(n) AS n
        FROM changes GROUP BY GROUPING SETS ((group_id,target),(target)) HAVING sum(n)<>0
    )
    MERGE INTO palisade.prevalence_rank r USING delta d
    ON r.tenant_id=coalesce(NEW.tenant_id,OLD.tenant_id) AND r.target_hash=d.target_hash
       AND r.group_id IS NOT DISTINCT FROM d.group_id AND r.target=d.target
    WHEN MATCHED AND r.devices=-d.n THEN DELETE
    WHEN MATCHED THEN UPDATE SET devices=r.devices+d.n
    WHEN NOT MATCHED THEN INSERT (tenant_id,group_id,target,target_hash,devices)
        VALUES (coalesce(NEW.tenant_id,OLD.tenant_id),d.group_id,d.target,d.target_hash,d.n);
    RETURN NULL;
END;
$$;
CREATE TRIGGER prevalence_votes_changed AFTER INSERT OR UPDATE OR DELETE ON palisade.prevalence_device_targets
    FOR EACH ROW EXECUTE FUNCTION palisade.prevalence_votes_changed();

CREATE FUNCTION palisade.sync_prevalence_devices(t uuid, ids uuid[]) RETURNS void LANGUAGE sql AS $$
    MERGE INTO palisade.prevalence_device_targets p USING (
        SELECT affected.id, d.group_id, d.targets FROM unnest(ids) AS affected(id)
        LEFT JOIN palisade.current_prevalence_targets(t,ids) d ON d.device_id=affected.id
    ) s ON p.tenant_id=t AND p.device_id=s.id
    WHEN MATCHED AND s.group_id IS NULL THEN DELETE
    WHEN MATCHED AND (p.group_id,p.targets) IS DISTINCT FROM (s.group_id,s.targets)
        THEN UPDATE SET group_id=s.group_id, targets=s.targets
    WHEN NOT MATCHED AND s.group_id IS NOT NULL THEN INSERT (tenant_id,device_id,group_id,targets)
        VALUES (t,s.id,s.group_id,s.targets)
$$;

-- The existing inventory projector writes member rows via INSERT and DELETE
-- while holding the tenant row lock. Both triggers see the committed-generation
-- set produced by that statement, including both halves of a group move.
CREATE FUNCTION palisade.prevalence_inventory_changed() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE batch record;
BEGIN
    FOR batch IN SELECT tenant_id,array_agg(DISTINCT device_id) AS ids FROM changed GROUP BY tenant_id LOOP
        PERFORM palisade.sync_prevalence_devices(batch.tenant_id,batch.ids);
    END LOOP;
    RETURN NULL;
END;
$$;
CREATE TRIGGER prevalence_member_added AFTER INSERT ON palisade.inventory_presence_member
    REFERENCING NEW TABLE AS changed FOR EACH STATEMENT EXECUTE FUNCTION palisade.prevalence_inventory_changed();
CREATE TRIGGER prevalence_member_removed AFTER DELETE ON palisade.inventory_presence_member
    REFERENCING OLD TABLE AS changed FOR EACH STATEMENT EXECUTE FUNCTION palisade.prevalence_inventory_changed();

-- Classification and inventory writers share the existing tenant lock. Take
-- it before looking up affected devices, so a concurrent activation or metadata
-- edit is visible on the next READ COMMITTED statement.
CREATE FUNCTION palisade.sync_prevalence_hashes(t uuid, hashes bytea[]) RETURNS void LANGUAGE plpgsql AS $$
DECLARE ids uuid[];
BEGIN
    PERFORM 1 FROM palisade.tenant WHERE id=t FOR NO KEY UPDATE;
    SELECT array_agg(DISTINCT device_id) INTO ids FROM palisade.inventory_presence_member
        WHERE tenant_id=t AND sha256=ANY(hashes);
    IF ids IS NOT NULL THEN PERFORM palisade.sync_prevalence_devices(t,ids); END IF;
END;
$$;

CREATE FUNCTION palisade.prevalence_classification_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        PERFORM palisade.sync_prevalence_hashes(tenant_id,array_agg(DISTINCT sha256))
        FROM (SELECT tenant_id,sha256 FROM previous UNION ALL SELECT tenant_id,sha256 FROM changed) h
        GROUP BY tenant_id ORDER BY tenant_id;
    ELSE
        PERFORM palisade.sync_prevalence_hashes(tenant_id,array_agg(DISTINCT sha256))
        FROM changed GROUP BY tenant_id ORDER BY tenant_id;
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER prevalence_identity_insert AFTER INSERT ON palisade.file_identity
    REFERENCING NEW TABLE AS changed FOR EACH STATEMENT EXECUTE FUNCTION palisade.prevalence_classification_changed();
CREATE TRIGGER prevalence_identity_delete AFTER DELETE ON palisade.file_identity
    REFERENCING OLD TABLE AS changed FOR EACH STATEMENT EXECUTE FUNCTION palisade.prevalence_classification_changed();
CREATE TRIGGER prevalence_identity_update AFTER UPDATE ON palisade.file_identity
    REFERENCING OLD TABLE AS previous NEW TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION palisade.prevalence_classification_changed();
CREATE TRIGGER prevalence_app_insert AFTER INSERT ON palisade.application_member
    REFERENCING NEW TABLE AS changed FOR EACH STATEMENT EXECUTE FUNCTION palisade.prevalence_classification_changed();
CREATE TRIGGER prevalence_app_delete AFTER DELETE ON palisade.application_member
    REFERENCING OLD TABLE AS changed FOR EACH STATEMENT EXECUTE FUNCTION palisade.prevalence_classification_changed();
CREATE TRIGGER prevalence_app_update AFTER UPDATE ON palisade.application_member
    REFERENCING OLD TABLE AS previous NEW TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION palisade.prevalence_classification_changed();
