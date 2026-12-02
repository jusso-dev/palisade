//! Simulation fidelity analysis (#71): flags policy rules that rely on
//! runtime facts absent from recorded events (`unsimulatable`), so operators
//! see exact fidelity gaps while the evaluator continues to fail closed.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::facts::PathVariable;
use crate::model::{Action, Field, Match, ObjectType, PolicyDocument, RuleId};
use crate::scope::{DeviceRef, PrincipalRef, Scope, ScopeSubject};
use crate::validate::ValidatedPolicy;

use super::Trace;
use super::record::field_name;
use super::simulate::FactsSnapshot;

/// A rule that depended on runtime facts absent from one or more recorded
/// events during simulation or policy testing (#71).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsimulatableRule {
    /// The rule's stable ID.
    pub rule_id: String,
    /// The rule's human short ID, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_id: Option<String>,
    /// The rule's name.
    pub rule_name: String,
    /// Distinct fidelity-gap categories explaining why the rule could not be
    /// fully simulated (`missing_group_sids`, `unresolved_path_variable`,
    /// `unverified_signer_details`, `missing_process_context`,
    /// `missing_path_acl`, `missing_scope_fact`, `missing_runtime_fact`).
    pub reasons: Vec<String>,
    /// Specific missing fields, path variables, or scope dimensions.
    pub missing_facts: Vec<String>,
    /// Number of evaluated events/items affected by this gap.
    pub affected_events: u64,
}

#[derive(Clone, Debug, Default)]
struct ScopeNeeds {
    user_sid: bool,
    user_groups: bool,
    user_account_name: bool,
    local_groups: bool,
    cloud_groups: bool,
    principal_set: bool,
    non_process_token: bool,
    device_id: bool,
    device_hostname: bool,
    device_groups: bool,
    device_tags: bool,
    device_other: bool,
    network: bool,
    sessions: bool,
    schedule: bool,
    instance_limit: bool,
}

impl ScopeNeeds {
    fn add_scope(&mut self, scope: &Scope) {
        if let Some(principals) = &scope.principals {
            if scope.subject != ScopeSubject::ProcessUser {
                self.non_process_token = true;
            }
            for entry in principals.include.iter().chain(&principals.exclude) {
                match entry {
                    PrincipalRef::Sid(_) | PrincipalRef::WellKnown(_) => {
                        self.user_sid = true;
                        self.user_groups = true;
                    }
                    PrincipalRef::DirectoryGroup(_) => self.user_groups = true,
                    PrincipalRef::LocalGroup(_) => self.local_groups = true,
                    PrincipalRef::CloudGroup(_) => self.cloud_groups = true,
                    PrincipalRef::UserPattern(_) => self.user_account_name = true,
                    PrincipalRef::PrincipalSet(_) => self.principal_set = true,
                }
            }
        }
        if let Some(devices) = &scope.devices {
            for entry in devices.include.iter().chain(&devices.exclude) {
                match entry {
                    DeviceRef::DeviceId(_) => self.device_id = true,
                    DeviceRef::HostnamePattern(_) => self.device_hostname = true,
                    DeviceRef::DirectoryComputerGroup(_) => self.device_groups = true,
                    DeviceRef::Tag(_) => self.device_tags = true,
                    DeviceRef::DeviceSet(_) | DeviceRef::CloudDeviceGroup(_) | DeviceRef::Ou(_) => {
                        self.device_other = true;
                    }
                }
            }
        }
        if scope.network.is_some() {
            self.network = true;
        }
        if scope.sessions.is_some() {
            self.sessions = true;
        }
        if scope.schedule.is_some() || scope.schedule_set.is_some() {
            self.schedule = true;
        }
        if scope.max_instances_per_session > 0 {
            self.instance_limit = true;
        }
    }
}

#[derive(Clone, Debug)]
struct RuleRequirements {
    rule_id: RuleId,
    display_id: Option<String>,
    rule_name: String,
    object_types: Vec<ObjectType>,
    allow_like: bool,
    fields: BTreeSet<Field>,
    path_vars: BTreeSet<(PathVariable, String)>,
    scope: ScopeNeeds,
}

impl RuleRequirements {
    fn applies_to(&self, object_type: ObjectType) -> bool {
        self.object_types.is_empty() || self.object_types.contains(&object_type)
    }
}

/// Precomputed per-rule fact requirements for fast, constant-memory
/// unsimulatable rule flagging across one or many recorded events (#71).
#[derive(Clone, Debug)]
pub struct FidelityIndex {
    rules: Vec<RuleRequirements>,
    by_id: BTreeMap<RuleId, usize>,
}

impl FidelityIndex {
    /// Builds the fidelity index for every active non-`defer` rule in `policy`.
    #[must_use]
    pub fn new(policy: &ValidatedPolicy) -> Self {
        Self::from_document(policy.document())
    }

    /// Builds the fidelity index directly from a policy document.
    #[must_use]
    pub fn from_document(doc: &PolicyDocument) -> Self {
        let mut policy_scope = ScopeNeeds::default();
        if let Some(scope) = &doc.policy.scope {
            policy_scope.add_scope(scope);
        }
        let mut rules = Vec::new();
        let mut by_id = BTreeMap::new();
        for set in &doc.rule_sets {
            for rule in &set.rules {
                if !rule.enabled || matches!(rule.action, Action::Defer {}) {
                    continue;
                }
                let mut fields = BTreeSet::new();
                let mut path_vars = BTreeSet::new();
                collect_match(&rule.match_, &mut fields, &mut path_vars);
                let mut scope = policy_scope.clone();
                if let Some(rule_scope) = &rule.scope {
                    scope.add_scope(rule_scope);
                }
                let allow_like = matches!(
                    rule.action,
                    Action::Allow {}
                        | Action::AllowContained(_)
                        | Action::AllowElevated(_)
                        | Action::TrustSource(_)
                        | Action::Ignore {}
                );
                let idx = rules.len();
                by_id.insert(rule.id, idx);
                rules.push(RuleRequirements {
                    rule_id: rule.id,
                    display_id: rule.display_id.clone(),
                    rule_name: rule.name.clone(),
                    object_types: rule.object_types.clone(),
                    allow_like,
                    fields,
                    path_vars,
                    scope,
                });
            }
        }
        Self { rules, by_id }
    }

    /// Evaluates which rules in the policy rely on runtime facts absent from
    /// `snapshot`.
    #[must_use]
    pub fn check_snapshot(&self, snapshot: &FactsSnapshot) -> Vec<UnsimulatableRule> {
        let mut out = Vec::new();
        for rule in &self.rules {
            if !rule.applies_to(snapshot.object_type) {
                continue;
            }
            let (reasons, missing_facts) = evaluate_rule_gaps(rule, snapshot);
            if !reasons.is_empty() {
                out.push(UnsimulatableRule {
                    rule_id: rule.rule_id.to_string(),
                    display_id: rule.display_id.clone(),
                    rule_name: rule.rule_name.clone(),
                    reasons: reasons.into_iter().collect(),
                    missing_facts: missing_facts.into_iter().collect(),
                    affected_events: 1,
                });
            }
        }
        out
    }

    /// Evaluates unsimulatable rules for `snapshot`, enriching static fact gap
    /// detection with exact unknown-fact records from the full `trace`.
    #[must_use]
    pub fn check_with_trace(
        &self,
        snapshot: &FactsSnapshot,
        trace: &Trace,
    ) -> Vec<UnsimulatableRule> {
        let mut by_rule: BTreeMap<RuleId, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
        for rule in &self.rules {
            if !rule.applies_to(snapshot.object_type) {
                continue;
            }
            let (reasons, missing_facts) = evaluate_rule_gaps(rule, snapshot);
            if !reasons.is_empty() {
                by_rule.insert(rule.rule_id, (reasons, missing_facts));
            }
        }
        for unknown in &trace.unknown_facts {
            let reason = reason_for_field(unknown.field, &unknown.notes);
            let fact = field_name(unknown.field).to_owned();
            for rule_ref in &unknown.rules {
                if self.by_id.contains_key(&rule_ref.rule_id) {
                    let entry = by_rule.entry(rule_ref.rule_id).or_default();
                    entry.0.insert(reason.to_owned());
                    entry.1.insert(fact.clone());
                }
            }
        }
        by_rule
            .into_iter()
            .filter_map(|(id, (reasons, missing_facts))| {
                let rule = self.rules.get(*self.by_id.get(&id)?)?;
                Some(UnsimulatableRule {
                    rule_id: rule.rule_id.to_string(),
                    display_id: rule.display_id.clone(),
                    rule_name: rule.rule_name.clone(),
                    reasons: reasons.into_iter().collect(),
                    missing_facts: missing_facts.into_iter().collect(),
                    affected_events: 1,
                })
            })
            .collect()
    }
}

/// Constant-memory accumulator of unsimulatable rule warnings across many
/// replayed events (e.g., 10M-event lookback reports).
#[derive(Clone, Debug, Default)]
pub struct FidelityAccumulator {
    by_rule: BTreeMap<RuleId, (BTreeSet<String>, BTreeSet<String>, u64)>,
}

impl FidelityAccumulator {
    /// Records any fidelity gaps for `snapshot` against `index`.
    pub fn tally(&mut self, index: &FidelityIndex, snapshot: &FactsSnapshot) {
        for rule in &index.rules {
            if !rule.applies_to(snapshot.object_type) {
                continue;
            }
            let (reasons, missing_facts) = evaluate_rule_gaps(rule, snapshot);
            if !reasons.is_empty() {
                let entry = self.by_rule.entry(rule.rule_id).or_default();
                entry.0.extend(reasons);
                entry.1.extend(missing_facts);
                entry.2 += 1;
            }
        }
    }

    /// Merges already-computed per-item warnings (e.g. from `check_with_trace`).
    pub fn merge_rules(&mut self, index: &FidelityIndex, warnings: &[UnsimulatableRule]) {
        for w in warnings {
            if let Ok(id) = w.rule_id.parse::<RuleId>()
                && index.by_id.contains_key(&id)
            {
                let entry = self.by_rule.entry(id).or_default();
                entry.0.extend(w.reasons.iter().cloned());
                entry.1.extend(w.missing_facts.iter().cloned());
                entry.2 += w.affected_events;
            }
        }
    }

    /// Produces the final warnings, sorted by `affected_events` descending,
    /// then `rule_id` ascending.
    #[must_use]
    pub fn finish(self, index: &FidelityIndex) -> Vec<UnsimulatableRule> {
        let mut out: Vec<UnsimulatableRule> = self
            .by_rule
            .into_iter()
            .filter_map(|(id, (reasons, missing_facts, affected_events))| {
                let rule = index.rules.get(*index.by_id.get(&id)?)?;
                Some(UnsimulatableRule {
                    rule_id: rule.rule_id.to_string(),
                    display_id: rule.display_id.clone(),
                    rule_name: rule.rule_name.clone(),
                    reasons: reasons.into_iter().collect(),
                    missing_facts: missing_facts.into_iter().collect(),
                    affected_events,
                })
            })
            .collect();
        out.sort_by(|a, b| {
            b.affected_events
                .cmp(&a.affected_events)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
        out
    }
}

fn collect_match(
    node: &Match,
    fields: &mut BTreeSet<Field>,
    path_vars: &mut BTreeSet<(PathVariable, String)>,
) {
    match node {
        Match::All(items) | Match::Any(items) => {
            for child in items {
                collect_match(child, fields, path_vars);
            }
        }
        Match::Not(child) => collect_match(child, fields, path_vars),
        Match::Ref(_) => {}
        Match::Criterion(c) => {
            fields.insert(c.field);
            if matches!(c.field, Field::PathFull | Field::PathDirectory) {
                for value in &c.values {
                    if let Some((var, raw)) = leading_path_var(value) {
                        path_vars.insert((var, raw));
                    }
                }
            }
        }
    }
}

fn leading_path_var(value: &str) -> Option<(PathVariable, String)> {
    let rest = value.strip_prefix('%')?;
    let end = rest.find('%')?;
    let name = &rest[..end];
    let var = PathVariable::from_name(name)?;
    Some((var, format!("%{}%", name.to_ascii_uppercase())))
}

fn has_bound_variable(snapshot: &FactsSnapshot, target: PathVariable) -> bool {
    snapshot
        .variables
        .iter()
        .any(|(k, v)| !v.is_empty() && PathVariable::from_name(k) == Some(target))
}

fn evaluate_rule_gaps(
    rule: &RuleRequirements,
    snapshot: &FactsSnapshot,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut reasons = BTreeSet::new();
    let mut missing = BTreeSet::new();

    for (var, display) in &rule.path_vars {
        if !has_bound_variable(snapshot, *var) {
            reasons.insert("unresolved_path_variable".to_owned());
            missing.insert(display.clone());
        }
    }

    for &field in &rule.fields {
        check_field(field, rule.allow_like, snapshot, &mut reasons, &mut missing);
    }

    check_scope(&rule.scope, snapshot, &mut reasons, &mut missing);

    (reasons, missing)
}

fn check_field(
    field: Field,
    allow_like: bool,
    snapshot: &FactsSnapshot,
    reasons: &mut BTreeSet<String>,
    missing: &mut BTreeSet<String>,
) {
    let c = &snapshot.context;
    let name = field_name(field);
    let mut mark = |reason: &str| {
        reasons.insert(reason.to_owned());
        missing.insert(name.to_owned());
    };

    match field {
        // Group SIDs
        Field::UserGroups if c.user_groups.is_none() => mark("missing_group_sids"),
        Field::UserPrimaryGroup if c.user_primary_group.is_none() => mark("missing_group_sids"),
        Field::DeviceGroups if c.device_groups.is_none() => mark("missing_group_sids"),

        // Process context
        Field::ProcessCommandLine | Field::ProcessArgv if c.process_command_line.is_none() => {
            mark("missing_process_context");
        }
        Field::UserIntegrityLevel if c.user_integrity_level.is_none() => {
            mark("missing_process_context");
        }

        // Signer verification & details
        Field::SignerPublisher | Field::SignerIssuer | Field::SignerLeafThumbprint => {
            if snapshot.facts.signers.is_none() {
                mark("unverified_signer_details");
            }
        }
        Field::SignerLeafThumbprintSha1 => {
            let has_detail = snapshot
                .facts
                .signers
                .as_ref()
                .is_some_and(|list| list.iter().any(|s| s.leaf_thumbprint_sha1.is_some()));
            if !has_detail {
                mark("unverified_signer_details");
            }
        }
        Field::SignerTbsHash => {
            let has_detail = snapshot
                .facts
                .signers
                .as_ref()
                .is_some_and(|list| list.iter().any(|s| s.leaf_tbs_hash.is_some()));
            if !has_detail {
                mark("unverified_signer_details");
            }
        }
        Field::SignerPca
        | Field::SignerRootThumbprint
        | Field::SignerRootThumbprintSha1
        | Field::SignerEku
        | Field::SignerSpkiSha256 => {
            mark("unverified_signer_details");
        }

        // Path ACL / volume trust for allow-like rules
        Field::PathFull | Field::PathDirectory => match &snapshot.facts.path {
            None => mark("missing_runtime_fact"),
            Some(p) if allow_like && (p.user_writable.is_none() || p.volume.is_none()) => {
                mark("missing_path_acl");
            }
            Some(p) if p.short_name_unresolved || p.fold_unknown => {
                mark("missing_path_acl");
            }
            _ => {}
        },
        Field::PathFileName | Field::PathExtension => {
            if snapshot.facts.path.is_none() {
                mark("missing_runtime_fact");
            }
        }
        Field::PathDriveType | Field::PathBus | Field::PathUserCanChangeAcl => {
            mark("missing_runtime_fact");
        }

        // Runtime probes, network, time, directory OU — never present in snapshots
        Field::EnvVar
        | Field::RegKey
        | Field::RegValue
        | Field::FsFile
        | Field::FsFolder
        | Field::NetIp
        | Field::NetMac
        | Field::NetDnsSuffix
        | Field::NetConnectedToServer
        | Field::NetLocation
        | Field::TimeWeekday
        | Field::TimeLocalTime
        | Field::TimeDate
        | Field::UserOu
        | Field::DeviceOu => {
            mark("missing_runtime_fact");
        }

        // Optional context fields
        Field::UserSid if c.user_sid.is_none() => mark("missing_runtime_fact"),
        Field::UserName if c.user_account_name.is_none() && c.user_upn.is_none() => {
            mark("missing_runtime_fact");
        }
        Field::UserIsAdmin if c.user_is_admin.is_none() => mark("missing_runtime_fact"),
        Field::UserIsElevated if c.user_is_elevated.is_none() => mark("missing_runtime_fact"),
        Field::UserIsServiceAccount if c.user_is_service_account.is_none() => {
            mark("missing_runtime_fact");
        }
        Field::UserIsSystem if c.user_is_system.is_none() => mark("missing_runtime_fact"),
        Field::DeviceHostname if c.device_hostname.is_none() => mark("missing_runtime_fact"),
        Field::DeviceFqdn if c.device_fqdn.is_none() => mark("missing_runtime_fact"),
        Field::DeviceDomain if c.device_domain.is_none() => mark("missing_runtime_fact"),
        Field::DeviceNetbios if c.device_netbios.is_none() => mark("missing_runtime_fact"),
        Field::DeviceAdSite if c.device_ad_site.is_none() => mark("missing_runtime_fact"),
        Field::DeviceTags if c.device_tags.is_none() => mark("missing_runtime_fact"),
        Field::DeviceOsVersion if c.device_os_version.is_none() => mark("missing_runtime_fact"),
        Field::DeviceOsBuild if c.device_os_build.is_none() => mark("missing_runtime_fact"),
        Field::DeviceOsEdition if c.device_os_edition.is_none() => mark("missing_runtime_fact"),
        Field::DeviceArch if c.device_arch.is_none() => mark("missing_runtime_fact"),
        Field::DeviceIsServer if c.device_is_server.is_none() => mark("missing_runtime_fact"),
        Field::DeviceIsDomainController if c.device_is_domain_controller.is_none() => {
            mark("missing_runtime_fact");
        }
        Field::DeviceIsLaptop if c.device_is_laptop.is_none() => mark("missing_runtime_fact"),
        Field::DeviceIsVdi if c.device_is_vdi.is_none() => mark("missing_runtime_fact"),
        Field::DeviceIsTerminalServer if c.device_is_terminal_server.is_none() => {
            mark("missing_runtime_fact");
        }
        Field::SessionType if c.session_type.is_none() => mark("missing_runtime_fact"),
        Field::SessionId if c.session_id.is_none() => mark("missing_runtime_fact"),
        Field::SessionClientHostname if c.session_client_hostname.is_none() => {
            mark("missing_runtime_fact");
        }
        Field::SessionClientIp if c.session_client_ip.is_none() => mark("missing_runtime_fact"),
        Field::SessionIsRemote if c.session_is_remote.is_none() => mark("missing_runtime_fact"),

        // Present or value-based fields (hashes, PE version metadata, etc.)
        _ => {}
    }
}

fn check_scope(
    scope: &ScopeNeeds,
    snapshot: &FactsSnapshot,
    reasons: &mut BTreeSet<String>,
    missing: &mut BTreeSet<String>,
) {
    let c = &snapshot.context;
    if scope.user_groups && c.user_groups.is_none() {
        reasons.insert("missing_group_sids".to_owned());
        missing.insert("scope.principals.groups".to_owned());
    }
    if scope.user_sid && c.user_sid.is_none() {
        reasons.insert("missing_scope_fact".to_owned());
        missing.insert("scope.principals.user_sid".to_owned());
    }
    if scope.user_account_name && c.user_account_name.is_none() {
        reasons.insert("missing_scope_fact".to_owned());
        missing.insert("scope.principals.user_account_name".to_owned());
    }
    if scope.local_groups {
        reasons.insert("missing_group_sids".to_owned());
        missing.insert("scope.principals.local_groups".to_owned());
    }
    if scope.cloud_groups {
        reasons.insert("missing_group_sids".to_owned());
        missing.insert("scope.principals.cloud_groups".to_owned());
    }
    if scope.principal_set && c.user_groups.is_none() {
        reasons.insert("missing_group_sids".to_owned());
        missing.insert("scope.principals.principal_set".to_owned());
    }
    if scope.non_process_token {
        reasons.insert("missing_scope_fact".to_owned());
        missing.insert("scope.principals.subject_token".to_owned());
    }
    if scope.device_id
        && snapshot
            .device_id
            .as_deref()
            .and_then(|s| s.parse::<palisade_core::Uuid7>().ok())
            .is_none()
    {
        reasons.insert("missing_scope_fact".to_owned());
        missing.insert("scope.devices.device_id".to_owned());
    }
    if scope.device_hostname && c.device_hostname.is_none() && c.device_fqdn.is_none() {
        reasons.insert("missing_scope_fact".to_owned());
        missing.insert("scope.devices.hostname".to_owned());
    }
    if scope.device_groups && c.device_groups.is_none() {
        reasons.insert("missing_group_sids".to_owned());
        missing.insert("scope.devices.groups".to_owned());
    }
    if scope.device_tags && c.device_tags.is_none() {
        reasons.insert("missing_scope_fact".to_owned());
        missing.insert("scope.devices.tags".to_owned());
    }
    if scope.device_other {
        reasons.insert("missing_scope_fact".to_owned());
        missing.insert("scope.devices".to_owned());
    }
    if scope.network {
        reasons.insert("missing_scope_fact".to_owned());
        missing.insert("scope.network".to_owned());
    }
    if scope.sessions && c.session_type.is_none() {
        reasons.insert("missing_scope_fact".to_owned());
        missing.insert("scope.sessions".to_owned());
    }
    if scope.schedule {
        reasons.insert("missing_scope_fact".to_owned());
        missing.insert("scope.schedule".to_owned());
    }
    if scope.instance_limit {
        reasons.insert("missing_scope_fact".to_owned());
        missing.insert("scope.max_instances_per_session".to_owned());
    }
}

fn reason_for_field(field: Field, notes: &[&str]) -> &'static str {
    if notes
        .iter()
        .any(|n| *n == "path_variable_unknown" || *n == "variable_unknown")
    {
        return "unresolved_path_variable";
    }
    if notes.contains(&"path_acl_unsafe") {
        return "missing_path_acl";
    }
    match field {
        Field::UserGroups | Field::UserPrimaryGroup | Field::DeviceGroups => "missing_group_sids",
        Field::ProcessCommandLine | Field::ProcessArgv | Field::UserIntegrityLevel => {
            "missing_process_context"
        }
        f if f.is_signer() => "unverified_signer_details",
        Field::PathFull | Field::PathDirectory => "missing_path_acl",
        _ => "missing_runtime_fact",
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use serde_json::json;

    use crate::model::{ObjectType, PolicyDocument};
    use crate::trace::simulate::{
        FactsSnapshot, FidelityIndex, Simulator, SnapshotContext, SnapshotFacts, SnapshotPath,
        SnapshotSigner, SnapshotSignerStatus, SnapshotState, SnapshotVolume, mode_source_of,
    };
    use crate::trace::{TraceLevel, TraceOptions};

    fn fidelity_policy() -> crate::validate::ValidatedPolicy {
        let doc = json!({
            "schema_version": "1.0.0",
            "policy": {
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
                "name": "Fidelity",
                "revision": 1,
                "mode": "audit",
                "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"]
            },
            "rule_sets": [{
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001",
                "name": "Rules",
                "kind": "allowlist",
                "rules": [
                    {
                        "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0001",
                        "name": "group-allow",
                        "object_types": ["executable"],
                        "match": {"all": [
                            {"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}},
                            {"criterion": {"field": "user.groups", "operator": "member_of", "values": ["S-1-5-32-544"]}}
                        ]},
                        "action": {"type": "allow"}
                    },
                    {
                        "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0002",
                        "name": "var-path-allow",
                        "object_types": ["executable"],
                        "match": {"criterion": {"field": "path.full", "operator": "wildcard", "values": ["%PROGRAMFILES%\\Corp\\*.exe"]}},
                        "action": {"type": "allow"}
                    },
                    {
                        "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0003",
                        "name": "signer-allow",
                        "object_types": ["executable"],
                        "match": {"criterion": {"field": "signer.publisher", "operator": "equals", "values": ["Corp Ltd"]}},
                        "action": {"type": "allow"}
                    },
                    {
                        "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0004",
                        "name": "cmdline-allow",
                        "object_types": ["executable"],
                        "match": {"all": [
                            {"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]}},
                            {"criterion": {"field": "process.command_line", "operator": "contains", "values": ["--safe"]}}
                        ]},
                        "action": {"type": "allow"}
                    }
                ]
            }]
        });
        PolicyDocument::from_json(&doc.to_string())
            .unwrap()
            .validate()
            .unwrap()
    }

    #[test]
    fn flags_missing_group_sids_path_vars_signer_and_process_context_and_clears_when_present() {
        let policy = fidelity_policy();
        let index = FidelityIndex::new(&policy);
        let sim = Simulator::new(&policy).unwrap();

        let sparse = FactsSnapshot {
            event_id: "ev-sparse".to_owned(),
            device_id: None,
            timestamp: None,
            object_type: ObjectType::Executable,
            facts: SnapshotFacts {
                values: [(
                    crate::model::Field::HashSha256,
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                )]
                .into_iter()
                .collect(),
                path: Some(SnapshotPath {
                    path: "C:\\Program Files\\Corp\\tool.exe".to_owned(),
                    alias: None,
                    short_name_unresolved: false,
                    fold_unknown: false,
                    user_writable: Some(false),
                    volume: Some(SnapshotVolume::Fixed),
                }),
                signers: None,
            },
            variables: Default::default(),
            context: SnapshotContext::default(),
            device_state: SnapshotState::default(),
            recorded: None,
        };

        let trace = sim
            .trace(&sparse, &TraceOptions::at(TraceLevel::Full))
            .unwrap();
        // Fails closed: audit mode records would-block because none of the allows have their facts.
        assert_eq!(
            trace.decision.as_ref().unwrap().outcome(),
            crate::decision::Outcome::AllowedAudit
        );
        assert_eq!(
            mode_source_of(&policy, &sparse, trace.decision.as_ref()),
            "policy_mode"
        );

        let flagged = index.check_with_trace(&sparse, &trace);
        let reasons_for = |name: &str| {
            flagged
                .iter()
                .find(|r| r.rule_name == name)
                .map(|r| r.reasons.clone())
                .unwrap_or_default()
        };
        assert!(reasons_for("group-allow").contains(&"missing_group_sids".to_owned()));
        assert!(reasons_for("var-path-allow").contains(&"unresolved_path_variable".to_owned()));
        assert!(reasons_for("signer-allow").contains(&"unverified_signer_details".to_owned()));
        assert!(reasons_for("cmdline-allow").contains(&"missing_process_context".to_owned()));

        // Now supply all facts: zero unsimulatable rules and the group allow succeeds.
        let mut rich = sparse;
        rich.event_id = "ev-rich".to_owned();
        rich.variables.insert(
            "PROGRAMFILES".to_owned(),
            vec!["C:\\Program Files".to_owned()],
        );
        rich.facts.signers = Some(vec![SnapshotSigner {
            status: SnapshotSignerStatus::Valid,
            catalog: false,
            publisher: Some("Other".to_owned()),
            issuer: None,
            leaf_thumbprint_sha256: None,
            leaf_thumbprint_sha1: None,
            leaf_tbs_hash: None,
            timestamp: None,
        }]);
        rich.context.user_groups = Some(vec!["S-1-5-32-544".to_owned()]);
        rich.context.process_command_line = Some("tool.exe --safe".to_owned());

        let rich_trace = sim
            .trace(&rich, &TraceOptions::at(TraceLevel::Full))
            .unwrap();
        assert_eq!(
            rich_trace.decision.as_ref().unwrap().outcome(),
            crate::decision::Outcome::Allowed
        );
        assert!(index.check_with_trace(&rich, &rich_trace).is_empty());
    }
}
