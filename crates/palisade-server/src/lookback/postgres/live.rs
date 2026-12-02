//! Current inbox projection on the same SQL snapshot as the signed policy and replay.
use super::{AnalysisError, DecisionWindow, storage, uuid};
use crate::{
    apps::{Evidence, PgApplications, Sighting, grouping},
    catalogue,
    discovery::store::PgImports,
    enrol::PgEnrolStore,
    inbox::{
        self, Escalation, Item,
        routes::{Ids, coverage_scan, ordered_imports, projected_counts, scope_evidence},
        scan::{Coverage, Scope, WINDOW_DAYS},
    },
    recommend::{draft, review},
};
use palisade_policy::bundle::{BundleSets, PolicyBundle};
use palisade_proto::events::{Event, HostId, Sha256Hex, Timestamp, Uuid7};
use sqlx::types::{Json, Uuid};
use std::collections::{BTreeMap, BTreeSet};
use tokio_stream::StreamExt;

pub(crate) struct LiveEvidence {
    pub(crate) coverage: Coverage,
    pub(crate) unresolved: BTreeMap<HostId, u64>,
}

// Replay streams to scratch storage. The live inbox scanner retains its input in memory.
// Decline this projection when a group's source exceeds the budget, never truncate it.
pub(crate) const MAX_LIVE_BYTES: usize = 64 * 1024 * 1024;

impl DecisionWindow {
    /// Live paths from completed generations of current, unrevoked members.
    /// Returns the remaining scan budget, or None if the group exceeds it.
    pub(crate) async fn inventory_sightings(
        &mut self,
        evidence: &mut Evidence,
    ) -> Result<Option<usize>, AnalysisError> {
        let tenant = uuid(self.tenant.0);
        let group = uuid(self.group);
        let mut budget = MAX_LIVE_BYTES;
        type InventoryRow = (Uuid, String, Vec<u8>, Option<bool>, Option<bool>, i64);
        let mut rows = sqlx::query_as::<_, InventoryRow>(
            "SELECT d.id,f.path,f.sha256,f.fixed_volume,f.user_writable,
                    (extract(epoch FROM f.observed_at)*1000000)::bigint
               FROM palisade.device d
               JOIN palisade.device_inventory_state s ON (d.tenant_id,d.id)=(s.tenant_id,s.device_id)
               JOIN palisade.device_inventory_file f ON (s.tenant_id,s.device_id,s.active_generation)
                   =(f.tenant_id,f.device_id,f.generation)
              WHERE d.tenant_id=$1 AND d.group_id=$2 AND NOT d.revoked AND s.complete AND f.removed_at IS NULL ORDER BY d.id,f.path_hash"
        )
        .bind(tenant)
        .bind(group)
        .fetch(self.tx.conn());
        while let Some((device, path, hash, fixed_volume, user_writable, at)) =
            rows.try_next().await.map_err(storage)?
        {
            let Some(left) = budget.checked_sub(128 + path.len()) else {
                return Ok(None);
            };
            budget = left;
            let device = HostId(
                Uuid7::from_bytes(*device.as_bytes())
                    .ok_or_else(|| storage("invalid inventory device"))?,
            );
            let hash = Sha256Hex::from_bytes(
                hash.try_into()
                    .map_err(|_| storage("invalid inventory hash"))?,
            );
            // A live path has a unique device/generation/path key in PostgreSQL.
            evidence.sightings.entry(hash).or_default().push(Sighting {
                device,
                path: Some(path),
                fixed_volume,
                user_writable,
                first_seen: Some(
                    Timestamp::from_unix_micros(at)
                        .ok_or_else(|| storage("invalid inventory timestamp"))?,
                ),
            });
        }
        drop(rows);

        Ok(Some(budget))
    }

    /// Resolve observed hashes through the authenticated tenant repository.
    pub(crate) async fn resolve_identities(
        &mut self,
        evidence: &mut Evidence,
    ) -> Result<Option<&'static str>, AnalysisError> {
        let hashes: BTreeSet<_> = evidence
            .sightings
            .keys()
            .chain(evidence.files.keys())
            .copied()
            .collect();
        let observed: Vec<_> = hashes.iter().map(|h| h.as_bytes().to_vec()).collect();
        let mut identities = PgEnrolStore::file_identities_in(&mut self.tx, self.tenant, &observed);
        let mut missing = None;
        while let Some(identity) = identities.try_next().await.map_err(storage)? {
            let Some((hash, content, _)) = identity else {
                missing.get_or_insert("file_identity");
                continue;
            };
            evidence.add_identity(hash, &content);
            // Unclassified files are omitted from the inbox denominator.
            let facts = &evidence.files[&hash];
            if !facts.empty && draft::object_type(facts).is_none() {
                missing.get_or_insert("file_policy_type");
            }
        }
        Ok(missing)
    }

    /// Only aggregate classifications cross the group boundary. Imported claims
    /// cannot request a tenant lookup for an otherwise unobserved hash.
    pub(crate) async fn load_file_rarity(
        &mut self,
        evidence: &mut Evidence,
    ) -> Result<(), AnalysisError> {
        use crate::analytics::rarity::{FileRarity, inventory_complete};

        let hashes: BTreeSet<_> = evidence
            .files
            .keys()
            .chain(evidence.sightings.keys())
            .collect();
        let observed: Vec<_> = hashes.iter().map(|h| h.as_bytes().to_vec()).collect();
        let complete = inventory_complete(&mut self.tx, self.tenant)
            .await
            .map_err(storage)?;
        let mut rows = sqlx::query_as::<_, (Vec<u8>, i64)>(
            "SELECT h.sha256, coalesce(r.devices_present,0)
             FROM unnest($2::bytea[]) AS h(sha256)
             LEFT JOIN palisade.inventory_presence_rank r
             ON r.tenant_id=$1 AND r.group_id IS NULL AND r.sha256=h.sha256",
        )
        .bind(uuid(self.tenant.0))
        .bind(&observed)
        .fetch(self.tx.conn());
        while let Some((bytes, devices)) = rows.try_next().await.map_err(storage)? {
            let hash = Sha256Hex::from_bytes(
                bytes
                    .try_into()
                    .map_err(|_| storage("invalid inventory hash"))?,
            );
            evidence.tenant_file_rarity.insert(
                hash,
                FileRarity::from_presence(usize::try_from(devices).map_err(storage)?, complete),
            );
        }
        Ok(())
    }

    /// Scoped inventory, identities and journal on the policy snapshot. A partial
    /// collection never escapes as complete evidence.
    pub(crate) async fn group_evidence(
        &mut self,
        since: i64,
        now: Timestamp,
        replay: Option<&mut Vec<Event>>,
    ) -> Result<Result<Evidence, &'static str>, AnalysisError> {
        let mut evidence = match self.collect_evidence(since, now, replay, true).await? {
            Ok(evidence) => evidence,
            Err(reason) => return Ok(Err(reason)),
        };
        if let Some(reason) = self.resolve_identities(&mut evidence).await? {
            return Ok(Err(reason));
        }
        self.load_file_rarity(&mut evidence).await?;
        Ok(Ok(evidence))
    }

    /// Inventory and authenticated journal before identity enrichment. Learning closure
    /// supplies its own exact-window sightings and uses decision events for replay only.
    pub(crate) async fn collect_evidence(
        &mut self,
        since: i64,
        now: Timestamp,
        mut replay: Option<&mut Vec<Event>>,
        include_learning: bool,
    ) -> Result<Result<Evidence, &'static str>, AnalysisError> {
        let tenant = uuid(self.tenant.0);
        let group = uuid(self.group);
        let mut evidence = Evidence::default();
        let Some(mut budget) = self.inventory_sightings(&mut evidence).await? else {
            return Ok(Err("live_scan_limit"));
        };
        let mut events = sqlx::query_as::<_, (Uuid, i64, String)>(
            "SELECT d.id, e.event_micros, e.envelope FROM palisade.agent_event e JOIN palisade.device d
               ON (d.tenant_id,d.id,d.group_id)=(e.tenant_id,e.device_id,e.group_id)
             WHERE e.tenant_id=$1 AND e.group_id=$2 AND NOT d.revoked
               AND e.event_micros > $3 AND e.event_micros <= $4
               AND ($5 OR (e.event_micros >= greatest((extract(epoch FROM d.enrolled_at)*1000000)::bigint, d.counter_group_since)
                           AND e.envelope::jsonb->>'event_type' <> 'learning.item'))
             ORDER BY e.device_id,e.seq",
        )
        .bind(tenant)
        .bind(group)
        .bind(since)
        .bind(now.unix_micros())
        .bind(include_learning)
        .fetch(self.tx.conn());
        let mut seen = BTreeSet::new();
        while let Some((device, micros, raw)) = events.try_next().await.map_err(storage)? {
            let Some(left) = budget.checked_sub(raw.len()) else {
                return Ok(Err("live_scan_limit"));
            };
            budget = left;
            let event = Event::from_json(&raw).map_err(storage)?;
            if event.tenant_id != self.tenant
                || uuid(event.host.id.0) != device
                || event.ts.unix_micros() != micros
            {
                return Ok(Err("decision_envelope_scope"));
            }
            if palisade_proto::discovery::is_forwarded_event(&event)
                || (replay.is_some()
                    && event.mode == Some(palisade_proto::events::EventMode::Simulate))
            {
                continue;
            }
            if !seen.insert(event.event_id) {
                if replay.is_some() {
                    return Ok(Err("ambiguous_event_id"));
                }
                continue;
            }
            let decision = crate::lookback::replay::is_replayable(&event);
            if decision {
                if event.file.as_ref().and_then(|f| f.hashes.sha256).is_none() {
                    return Ok(Err("execution_file_identity"));
                }
                if event.aggregate.as_ref().is_some_and(|a| a.count.get() > 1) {
                    return Ok(Err("aggregated_execution_coverage"));
                }
            }
            evidence.add_event(&event);
            evidence.add_learning_sighting(&event);
            if decision && let Some(events) = replay.as_deref_mut() {
                events.push(event);
            }
        }
        drop(events);
        Ok(Ok(evidence))
    }

    pub(crate) async fn current_evidence(
        &mut self,
        bundle: &PolicyBundle,
        now: Timestamp,
        devices_with_inventory: i64,
    ) -> Result<Result<(LiveEvidence, inbox::Refresh), &'static str>, AnalysisError> {
        if self.members.is_empty() {
            return Ok(Err("active_group_members"));
        }
        if usize::try_from(devices_with_inventory).ok() != Some(self.members.len()) {
            return Ok(Err("completed_device_inventory"));
        }
        let tenant = uuid(self.tenant.0);
        let group = uuid(self.group);
        let since = now
            .unix_micros()
            .saturating_sub(WINDOW_DAYS * 86_400_000_000);
        let mut evidence = match self.group_evidence(since, now, None).await? {
            Ok(evidence) => evidence,
            Err(reason) => return Ok(Err(reason)),
        };
        let observed: Vec<_> = evidence
            .files
            .keys()
            .map(|h| h.as_bytes().to_vec())
            .collect();
        let apps = PgApplications::list_in(&mut self.tx, self.tenant, Some(&observed))
            .await
            .map_err(storage)?;
        let imports = ordered_imports(
            PgImports::group_items_in(&mut self.tx, self.tenant, self.group)
                .await
                .map_err(storage)?,
        )
        .map_err(storage)?;
        if imports.iter().any(|i| i.key().is_none()) {
            return Ok(Err("discovery_file_identity"));
        }
        let catalogue = catalogue::store::Store::read_in(&mut self.tx, self.tenant)
            .await
            .map_err(storage)?;
        let existing: Vec<(Json<Item>, i64)> = sqlx::query_as(
            "SELECT item, revision FROM palisade.inbox_item WHERE tenant_id=$1 AND group_id=$2 ORDER BY key",
        )
        .bind(tenant)
        .bind(group)
        .fetch_all(self.tx.conn())
        .await
        .map_err(storage)?;
        let reviews: Vec<Json<review::Item>> = sqlx::query_scalar(
            "SELECT item FROM palisade.recommendation_item WHERE tenant_id=$1
             AND item->'destination'->>'group'=$2 ORDER BY id",
        )
        .bind(tenant)
        .bind(self.group.to_string())
        .fetch_all(self.tx.conn())
        .await
        .map_err(storage)?;
        let devices = self.members.clone();
        let group = self.group;
        let tenant_id = self.tenant;
        let policy = bundle
            .validate()
            .map_err(|_| AnalysisError::Policy("invalid inbox policy".into()))?;
        let library = BundleSets::new(bundle);
        tokio::task::spawn_blocking(move || {
            let mut ids = Ids::new(now);
            let stored_ids: BTreeSet<_> = apps.iter().map(|a| a.id).collect();
            let mut apps = grouping::group(&evidence, &apps, &mut || ids.next());
            for app in &mut apps.applications {
                if !stored_ids.contains(&app.id) {
                    // New components have sorted usable grouping keys. Components sharing a
                    // key and shared-runtime class are joined by the grouper. Reuse the
                    // same scoped subject across scans without writing tenant-wide apps.
                    let key = app
                        .keys
                        .first()
                        .ok_or_else(|| storage("missing grouping key"))?;
                    let bytes = serde_json::to_vec(&(
                        "inbox-app",
                        tenant_id,
                        group,
                        app.shared_component,
                        key,
                    ))
                    .map_err(storage)?;
                    let digest = palisade_proto::policy_bundle::content_hash(&bytes);
                    let mut id = [0u8; 16];
                    id[6..].copy_from_slice(&digest.as_bytes()[..10]);
                    id[6] = 0x70 | (id[6] & 0x0f);
                    id[8] = 0x80 | (id[8] & 0x3f);
                    app.id = Uuid7::from_bytes(id)
                        .ok_or_else(|| storage("invalid projected application ID"))?;
                }
            }
            scope_evidence(&mut evidence, &mut apps.applications, &devices, &imports);
            let matching = catalogue::match_with_weight(
                &catalogue.state.effective(),
                &apps.applications,
                &evidence,
                catalogue.state.business_weight_percent,
            );
            let scope = Scope {
                group: Some(group),
                devices: Some(devices.clone()),
            };
            let scan = coverage_scan(
                &evidence,
                &apps.applications,
                &scope,
                Some((&policy, &library)),
                now,
                &imports,
                Some(&matching),
            )
            .map_err(storage)?;
            if scan.coverage.executions != evidence.executions.len() as u64 {
                return Ok(Err("execution_file_identity"));
            }
            let existing = existing
                .into_iter()
                .map(|(Json(mut item), revision)| {
                    item.revision = u64::try_from(revision).map_err(storage)?;
                    Ok(item)
                })
                .collect::<Result<Vec<_>, AnalysisError>>()?;
            let reviews: Vec<_> = reviews.into_iter().map(|i| i.0).collect();
            let changes = inbox::refresh(
                &existing,
                &scan,
                &reviews,
                Some(group),
                &Escalation::default(),
                now,
                &mut || ids.next(),
            );
            if ids.failed {
                return Err(storage("fresh projection ID unavailable"));
            }
            let unresolved = projected_counts(&existing, &changes, &evidence, &devices);
            Ok(Ok((
                LiveEvidence {
                    coverage: scan.coverage,
                    unresolved,
                },
                changes,
            )))
        })
        .await
        .map_err(storage)?
    }
}
