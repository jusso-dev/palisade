//! The console's computers: enrolled devices, read from the enrolment tables.

use std::collections::BTreeMap;

use palisade_proto::events::{HostId, Timestamp, Uuid7};
use sqlx::types::{Json, Uuid};

use crate::db::{DbError, TenantTx};
use crate::enrol::EnrolService;
use crate::enrol::connectivity::{self, Connectivity};
use crate::mgmt::groups::{DeviceStatus, EnforcementMode, ManagedComputer};

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    tenant_id: Uuid,
    group_id: Uuid,
    hostname: String,
    domain: Option<String>,
    hardware_serial: Option<String>,
    ou: String,
    tags: Vec<String>,
    enrolled_us: i64,
    seen_us: Option<i64>,
    last_ip: Option<String>,
    agent_version: Option<String>,
    os_build: Option<String>,
    quarantined: bool,
    duplicate_suspected: bool,
    stale: bool,
    placement: String,
    placement_locked: bool,
    smbios_uuid: Option<String>,
    health: Option<String>,
    reasons: Option<Json<Vec<String>>>,
    platform: Option<String>,
    mode: Option<String>,
    reported_version: Option<i64>,
    wanted_version: Option<i64>,
    current: Option<bool>,
    applied: Option<Json<BTreeMap<String, i64>>>,
    wanted: Option<Json<BTreeMap<String, i64>>>,
}

fn time(micros: i64) -> Option<Timestamp> {
    Timestamp::from_unix_micros(micros)
}

/// The value of `key=` in the agent's platform summary.
fn flag<'a>(platform: &'a str, key: &str) -> Option<&'a str> {
    platform
        .split_ascii_whitespace()
        .find_map(|part| part.strip_prefix(key)?.strip_prefix('='))
}

/// The release that `build` belongs to. Empty if it is not a known one.
fn os_name(build: i64, server: bool) -> &'static str {
    match (server, build) {
        (true, 26_100..) => "Windows Server 2025",
        (true, 20_348) => "Windows Server 2022",
        (true, 17_763) => "Windows Server 2019",
        (true, 14_393) => "Windows Server 2016",
        (false, 22_000..) => "Windows 11",
        (false, 10_240..=19_999) => "Windows 10",
        _ => "",
    }
}

impl Row {
    fn into_computer(self, service: &EnrolService, now: Timestamp) -> Option<ManagedComputer> {
        let device = HostId(Uuid7::from_bytes(*self.id.as_bytes())?);
        let platform = self.platform.unwrap_or_default();
        let class = flag(&platform, "class")
            .unwrap_or_default()
            .to_ascii_lowercase();
        // A session host is a server, unless the client edition for many
        // sessions runs on it.
        let is_server = class.contains("server")
            || (flag(&platform, "session_host") == Some("true")
                && flag(&platform, "multi_session") == Some("false"));
        let machine_type = if is_server { "server" } else { "workstation" };
        // `10.0.26100.1234`, or the build alone.
        let os_build = self
            .os_build
            .as_deref()
            .and_then(|b| {
                b.split('.')
                    .filter_map(|p| p.parse::<i64>().ok())
                    .find(|n| *n > 1000)
            })
            .unwrap_or(0);
        let connectivity = connectivity::classify(
            service.push_connected(device),
            self.seen_us.and_then(time),
            self.stale,
            now,
            service.checkin_interval_s(),
        );
        Some(ManagedComputer {
            id: self.id.to_string(),
            tenant_id: self.tenant_id.to_string(),
            primary_group_id: self.group_id.to_string(),
            additional_group_ids: Vec::new(),
            hostname: self.hostname,
            domain: self
                .domain
                .filter(|d| !d.trim().is_empty())
                .unwrap_or_else(|| "none".to_owned()),
            ou: self.ou,
            machine_type: machine_type.to_owned(),
            os_build,
            os_edition: os_name(os_build, machine_type != "workstation").to_owned(),
            agent_version: self.agent_version.unwrap_or_default(),
            ip_address: self.last_ip.unwrap_or_default(),
            tags: self.tags,
            assignment_locked: self.placement_locked,
            assignment_reason: self.placement,
            desired_revisions: self.wanted.map(|j| j.0).unwrap_or_default(),
            applied_revisions: self.applied.map(|j| j.0).unwrap_or_default(),
            mode: match self.mode.as_deref() {
                Some("enforce") => EnforcementMode::Enforce,
                Some("monitor") => EnforcementMode::PassThrough,
                _ => EnforcementMode::Audit,
            },
            disabled: false,
            hardware_uuid: self.smbios_uuid,
            hardware_serial: self.hardware_serial.filter(|s| !s.trim().is_empty()),
            device: Some(DeviceStatus {
                connectivity: match connectivity {
                    Connectivity::Online => "online",
                    Connectivity::Polling => "polling",
                    Connectivity::Offline => "offline",
                    Connectivity::Stale => "stale",
                }
                .to_owned(),
                last_checkin: self.seen_us.and_then(time).map(|t| t.to_string()),
                enrolled_at: time(self.enrolled_us)?.to_string(),
                health: self.health,
                health_reasons: self.reasons.map(|j| j.0).unwrap_or_default(),
                mode_reported: self.mode.is_some(),
                policy_version: self.reported_version,
                desired_policy_version: self.wanted_version,
                policy_current: self.current.unwrap_or(false),
                quarantined: self.quarantined,
                duplicate_suspected: self.duplicate_suspected,
            }),
        })
    }
}

/// Every enrolled device in the tenants that `tx` has in scope.
pub(super) async fn read(
    tx: &mut TenantTx,
    service: &EnrolService,
    now: Timestamp,
) -> Result<BTreeMap<String, ManagedComputer>, DbError> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT d.id, d.tenant_id, d.group_id, d.hostname,
                d.domain, d.hardware_serial, d.ou, d.tags,
                (extract(epoch FROM d.enrolled_at) * 1000000)::bigint AS enrolled_us,
                (extract(epoch FROM d.last_seen) * 1000000)::bigint AS seen_us,
                d.last_ip, d.agent_version, d.os_build, d.quarantined, d.duplicate_suspected,
                d.stale_at IS NOT NULL AS stale, d.placement, d.placement_locked, d.smbios_uuid,
                h.summary #>> '{}' AS health,
                COALESCE(h.detail -> 'degraded_reasons', '[]')
                || COALESCE((SELECT jsonb_agg((s ->> 'name') || COALESCE(': ' || (s ->> 'message'), ''))
                             FROM jsonb_path_query(h.detail,
                                 '$.subsystems[*] ? (@.status != \"ok\")') s), '[]') AS reasons,
                jsonb_path_query_first(h.detail,
                    '$.subsystems[*] ? (@.name == \"platform_flags\").message') #>> '{}' AS platform,
                h.mode ->> 'mode' AS mode,
                d.reported_policy_version AS reported_version,
                COALESCE(t.version, p.version) AS wanted_version,
                d.reported_bundle_hash = COALESCE(t.bundle_hash, p.bundle_hash) AS current,
                applied.revisions AS applied, wanted.revisions AS wanted
         FROM palisade.device d
         LEFT JOIN palisade.device_health h ON h.tenant_id = d.tenant_id AND h.device_id = d.id
         LEFT JOIN palisade.device_policy t ON t.tenant_id = d.tenant_id AND t.device_id = d.id
         LEFT JOIN palisade.published_policy p ON p.tenant_id = d.tenant_id AND p.group_id = d.group_id
              AND d.group_id = COALESCE(d.enrolled_group_id, d.group_id)
         LEFT JOIN palisade.console_publication applied ON applied.tenant_id = d.tenant_id
              AND applied.bundle_hash = d.reported_bundle_hash
              AND COALESCE(applied.device_id, d.id) = d.id
         LEFT JOIN palisade.console_publication wanted ON wanted.tenant_id = d.tenant_id
              AND wanted.bundle_hash = COALESCE(t.bundle_hash, p.bundle_hash)
              AND COALESCE(wanted.device_id, d.id) = d.id
         WHERE NOT d.revoked",
    )
    .fetch_all(tx.conn())
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|r| r.into_computer(service, now))
        .map(|c| (c.id.clone(), c))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_flags_and_releases_are_read() {
        let p = "class=Server arch=x86_64 server_core=false version=0.1.0";
        assert_eq!(flag(p, "class"), Some("Server"));
        assert_eq!(flag(p, "core"), None);
        assert_eq!(os_name(26_100, true), "Windows Server 2025");
        assert_eq!(os_name(26_100, false), "Windows 11");
        assert_eq!(os_name(19_045, false), "Windows 10");
        assert_eq!(os_name(0, true), "");
    }
}
