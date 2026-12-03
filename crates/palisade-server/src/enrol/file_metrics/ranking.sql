SELECT jsonb_build_object('device_count_present', devices, 'target',
    CASE WHEN $3='application' THEN jsonb_build_object('by','application','id',target->>1)
         ELSE jsonb_strip_nulls(jsonb_build_object('by','publisher','certificate',$3::text,
                                                   'tbs_sha256',target->>1,'product',target->>2)) END)
FROM palisade.prevalence_rank
WHERE tenant_id=$1 AND (($2::uuid IS NULL AND group_id IS NULL) OR group_id=$2)
  AND target->>0 = CASE WHEN $4 THEN $3 || '_product' ELSE $3 END
ORDER BY devices DESC, (target->>1) COLLATE "C", (target->>2) COLLATE "C" LIMIT $5
