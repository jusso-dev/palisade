-- $1 tenant, $2 optional group, $3 file hash or certificate TBS SHA-256,
-- $4 as-of micros, $5 dimension, $6 optional product, $7 application UUID.
WITH members AS NOT MATERIALIZED (
    SELECT id,coalesce(counter_group_since,0) AS period
    FROM palisade.device WHERE tenant_id=$1 AND group_id=$2 AND NOT revoked
), target AS (
    SELECT $3::bytea AS sha256, NULL::text AS version WHERE $5 = 'file'
    UNION ALL
    SELECT i.sha256, (i.prevalence).file_version FROM palisade.file_identity i
    WHERE i.tenant_id=$1 AND (($5='leaf' AND (i.prevalence).leaf=encode($3,'hex'))
                          OR ($5='pca' AND (i.prevalence).pca=encode($3,'hex')))
      AND ($6::text IS NULL OR (i.prevalence).product=$6)
    UNION ALL
    SELECT a.sha256, coalesce(nullif(btrim(a.version),''), (
        SELECT coalesce((i.prevalence).product_version, (i.prevalence).file_version)
        FROM palisade.file_identity i WHERE i.tenant_id=$1 AND i.sha256=a.sha256))
    FROM palisade.application_member a
    WHERE $5='application' AND a.tenant_id=$1 AND a.application_id=$7
), history AS (
    -- Use the (tenant,hash,...) indexes even before post-migration statistics
    -- catch up. A join can scan every device/hash row for each target member.
    SELECT m.* FROM palisade.file_metric_device m
    WHERE m.tenant_id=$1 AND m.sha256=ANY(ARRAY(SELECT sha256 FROM target))
      AND ($2::uuid IS NULL OR (m.device_id,m.period) IN (SELECT * FROM members))
), inventory AS (
    SELECT m.device_id, m.group_id, t.sha256, t.version
    FROM target t CROSS JOIN LATERAL (
        -- Keep each hash/version paired with one indexed inventory lookup.
        SELECT device_id, group_id FROM palisade.inventory_presence_member
        WHERE tenant_id=$1 AND sha256=t.sha256 AND ($2::uuid IS NULL OR group_id=$2)
        OFFSET 0
    ) m
), visible AS (
    SELECT t.* FROM target t WHERE
        ($2::uuid IS NULL AND ($5 <> 'file' OR EXISTS
            (SELECT FROM palisade.file_identity i WHERE i.tenant_id=$1 AND i.sha256=t.sha256)))
        OR t.sha256 IN (SELECT sha256 FROM history)
        OR t.sha256 IN (SELECT sha256 FROM inventory)
), devices AS (
    SELECT m.device_id,min(m.first_micros) AS first_at,min(m.legacy_seen_by) AS legacy_at,max(m.last_micros) AS last_at,max(m.last_run) AS last_run
    FROM history m
    GROUP BY m.device_id
), observed AS (
    SELECT CASE WHEN min(legacy_at)<min(first_at) THEN NULL ELSE min(first_at) END AS first_at,
        max(last_at) AS last_at,
        jsonb_object_agg(device_id,first_at) FILTER (WHERE first_at IS NOT NULL AND (legacy_at IS NULL OR first_at<=legacy_at)) AS first_devices,
        count(last_run) AS ever,
        count(*) FILTER (WHERE last_run>$4::bigint-86400000000) AS d1,
        count(*) FILTER (WHERE last_run>$4::bigint-7*86400000000) AS d7,
        count(*) FILTER (WHERE last_run>$4::bigint-30*86400000000) AS d30
    FROM devices
), active AS (
    SELECT id FROM palisade.device WHERE tenant_id=$1 AND ($2::uuid IS NULL OR group_id=$2) AND NOT revoked
        AND coalesce(last_seen,enrolled_at)>'epoch'::timestamptz+($4::bigint-30*86400000000)*interval '1 microsecond'
        AND coalesce(last_seen,enrolled_at)<='epoch'::timestamptz+$4::bigint*interval '1 microsecond'
), copies AS (
    SELECT count(DISTINCT m.device_id) AS n,count(DISTINCT m.device_id) FILTER (WHERE m.device_id IN (SELECT id FROM active)) AS active_copies,array_agg(DISTINCT m.group_id ORDER BY m.group_id) AS groups
    FROM inventory m
), distribution AS (
    SELECT version, count(DISTINCT device_id) AS devices FROM inventory GROUP BY version
), windows AS (
    SELECT days,$4::bigint-days*86400000000 AS start_at, floor($4::numeric/86400000000)::bigint AS today
    FROM (VALUES (7),(30)) AS w(days)
), buckets AS (
    SELECT w.days, b.runs, CASE
        WHEN b.latest_run<=w.start_at OR b.earliest_run>$4 THEN 0
        WHEN b.earliest_run>w.start_at AND b.latest_run<=$4 THEN b.runs
        -- Within-day distribution is only known while those journal rows survive.
        ELSE (SELECT CASE WHEN sum(e.metric_runs)=b.runs THEN
                    coalesce(sum(e.metric_runs) FILTER (WHERE e.metric_last>w.start_at AND e.metric_last<=$4),0) END
              FROM palisade.agent_event e WHERE e.tenant_id=$1 AND e.metric_hash=b.sha256 AND e.metric_runs>0
                AND (e.device_id,e.metric_period)=(b.device_id,b.period)
                AND e.metric_last BETWEEN b.earliest_run AND b.latest_run)
        END AS included
    FROM windows w JOIN palisade.file_execution_day b
        ON b.tenant_id=$1 AND b.sha256=ANY(ARRAY(SELECT sha256 FROM target)) AND b.day_number BETWEEN w.today-w.days AND w.today
    WHERE $2::uuid IS NULL OR (b.device_id,b.period) IN (SELECT * FROM members)
), totals AS (
    SELECT w.days,CASE WHEN count(b.runs)=count(b.included) THEN coalesce(sum(b.included),0) END AS runs
    FROM windows w LEFT JOIN buckets b ON b.days=w.days GROUP BY w.days
)
SELECT observed.first_at, observed.last_at,coalesce(first_devices,'{}') AS first_devices,ever,d1,d7,d30,
    copies.n AS present,copies.active_copies,coalesce(copies.groups,'{}')::text[] AS groups,(SELECT count(*) FROM active) AS active_devices,
    (SELECT count(DISTINCT u.user_hash) FROM palisade.file_metric_user u
     WHERE u.tenant_id=$1 AND u.sha256=ANY(ARRAY(SELECT sha256 FROM target)) AND ($2::uuid IS NULL OR (u.device_id,u.period) IN (SELECT * FROM members))) AS users,
    (SELECT CASE WHEN runs IS NOT NULL THEN least(runs,18446744073709551615)::text END FROM totals WHERE days=7) AS runs7,
    (SELECT CASE WHEN runs IS NOT NULL THEN least(runs,18446744073709551615)::text END FROM totals WHERE days=30) AS runs30,
    (SELECT count(*) FROM visible) AS distinct_files,
    (SELECT count(DISTINCT version) FROM visible) AS distinct_versions,
    (SELECT count(*) FROM visible WHERE version IS NULL) AS files_without_version,
    (SELECT coalesce(jsonb_object_agg(version,devices),'{}') FROM distribution WHERE version IS NOT NULL) AS versions,
    coalesce((SELECT devices FROM distribution WHERE version IS NULL),0) AS devices_without_version
FROM observed,copies WHERE EXISTS (SELECT FROM visible)
