//! Simulation fidelity analysis (#71): flags rules relying on runtime facts absent from recorded events.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::facts::PathVariable;
use crate::model::{Action, Field, Match, ObjectType, PolicyDocument, RuleId};
use crate::scope::{DeviceRef, PrincipalRef, Scope, ScopeSubject};
use crate::validate::ValidatedPolicy;

use super::Trace;
use super::record::field_name;
use super::simulate::FactsSnapshot;

/// A rule that depended on runtime facts absent from one or more recorded events (#71).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsimulatableRule {
    /// The rule's stable ID.
    pub rule_id: String,
    /// The rule's human short ID, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_id: Option<String>,
    /// The rule's name.
    pub rule_name: String,
    /// Distinct fidelity-gap categories explaining why the rule could not be fully simulated.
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
            self.non_process_token |= scope.subject != ScopeSubject::ProcessUser;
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
        self.network |= scope.network.is_some();
        self.sessions |= scope.sessions.is_some();
        self.schedule |= scope.schedule.is_some() || scope.schedule_set.is_some();
        self.instance_limit |= scope.max_instances_per_session > 0;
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

    fn to_warning(
        &self,
        reasons: BTreeSet<String>,
        missing_facts: BTreeSet<String>,
        affected_events: u64,
    ) -> UnsimulatableRule {
        UnsimulatableRule {
            rule_id: self.rule_id.to_string(),
            display_id: self.display_id.clone(),
            rule_name: self.rule_name.clone(),
            reasons: reasons.into_iter().collect(),
            missing_facts: missing_facts.into_iter().collect(),
            affected_events,
        }
    }
}

/// Precomputed per-rule fact requirements for fast, constant-memory unsimulatable rule flagging (#71).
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
                by_id.insert(rule.id, rules.len());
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

    /// Evaluates which rules in the policy rely on runtime facts absent from `snapshot`.
    #[must_use]
    pub fn check_snapshot(&self, snapshot: &FactsSnapshot) -> Vec<UnsimulatableRule> {
        self.rules
            .iter()
            .filter(|r| r.applies_to(snapshot.object_type))
            .filter_map(|rule| {
                let (reasons, missing_facts) = evaluate_rule_gaps(rule, snapshot);
                (!reasons.is_empty()).then(|| rule.to_warning(reasons, missing_facts, 1))
            })
            .collect()
    }

    /// Evaluates unsimulatable rules for `snapshot`, enriching static gap detection with `trace`.
    #[must_use]
    pub fn check_with_trace(
        &self,
        snapshot: &FactsSnapshot,
        trace: &Trace,
    ) -> Vec<UnsimulatableRule> {
        let mut by_rule: BTreeMap<RuleId, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
        for rule in self
            .rules
            .iter()
            .filter(|r| r.applies_to(snapshot.object_type))
        {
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
                Some(
                    self.rules
                        .get(*self.by_id.get(&id)?)?
                        .to_warning(reasons, missing_facts, 1),
                )
            })
            .collect()
    }
}

/// Constant-memory accumulator of unsimulatable rule warnings across many replayed events.
#[derive(Clone, Debug, Default)]
pub struct FidelityAccumulator {
    by_rule: BTreeMap<RuleId, (BTreeSet<String>, BTreeSet<String>, u64)>,
}

impl FidelityAccumulator {
    /// Records any fidelity gaps for `snapshot` against `index`.
    pub fn tally(&mut self, index: &FidelityIndex, snapshot: &FactsSnapshot) {
        for rule in index
            .rules
            .iter()
            .filter(|r| r.applies_to(snapshot.object_type))
        {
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

    /// Produces the final warnings, sorted by `affected_events` descending, then `rule_id` ascending.
    #[must_use]
    pub fn finish(self, index: &FidelityIndex) -> Vec<UnsimulatableRule> {
        let mut out: Vec<UnsimulatableRule> = self
            .by_rule
            .into_iter()
            .filter_map(|(id, (reasons, missing_facts, affected_events))| {
                Some(index.rules.get(*index.by_id.get(&id)?)?.to_warning(
                    reasons,
                    missing_facts,
                    affected_events,
                ))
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
                    if let Some(pair) = leading_path_var(value) {
                        path_vars.insert(pair);
                    }
                }
            }
        }
    }
}

fn leading_path_var(value: &str) -> Option<(PathVariable, String)> {
    let rest = value.strip_prefix('%')?;
    let name = &rest[..rest.find('%')?];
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
    let signers = snapshot.facts.signers.as_deref();
    let reason = match field {
        Field::UserGroups if c.user_groups.is_none() => Some("missing_group_sids"),
        Field::UserPrimaryGroup if c.user_primary_group.is_none() => Some("missing_group_sids"),
        Field::DeviceGroups if c.device_groups.is_none() => Some("missing_group_sids"),
        Field::ProcessCommandLine
        | Field::ProcessArgv
        | Field::ProcessParam
        | Field::ProcessDecodedCmdline
        | Field::ProcessArgCount
            if c.process_command_line.is_none() =>
        {
            Some("missing_process_context")
        }
        Field::UserIntegrityLevel if c.user_integrity_level.is_none() => {
            Some("missing_process_context")
        }
        Field::SignerPublisher | Field::SignerIssuer | Field::SignerLeafThumbprint
            if signers.is_none() =>
        {
            Some("unverified_signer_details")
        }
        Field::SignerLeafThumbprintSha1
            if !signers.is_some_and(|l| l.iter().any(|s| s.leaf_thumbprint_sha1.is_some())) =>
        {
            Some("unverified_signer_details")
        }
        Field::SignerTbsHash
            if !signers.is_some_and(|l| l.iter().any(|s| s.leaf_tbs_hash.is_some())) =>
        {
            Some("unverified_signer_details")
        }
        Field::SignerPca
        | Field::SignerRootThumbprint
        | Field::SignerRootThumbprintSha1
        | Field::SignerEku
        | Field::SignerSpkiSha256 => Some("unverified_signer_details"),
        Field::PathFull | Field::PathDirectory => match &snapshot.facts.path {
            None => Some("missing_runtime_fact"),
            Some(p)
                if (allow_like && (p.user_writable.is_none() || p.volume.is_none()))
                    || p.short_name_unresolved
                    || p.fold_unknown =>
            {
                Some("missing_path_acl")
            }
            _ => None,
        },
        Field::PathFileName | Field::PathExtension if snapshot.facts.path.is_none() => {
            Some("missing_runtime_fact")
        }
        Field::PathRequested
        | Field::PathDriveType
        | Field::PathBus
        | Field::PathUserCanChangeAcl
        | Field::EnvVar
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
        | Field::DeviceOu => Some("missing_runtime_fact"),
        _ => {
            let absent = match field {
                Field::UserSid => c.user_sid.is_none(),
                Field::UserName => c.user_account_name.is_none() && c.user_upn.is_none(),
                Field::UserIsAdmin => c.user_is_admin.is_none(),
                Field::UserIsElevated => c.user_is_elevated.is_none(),
                Field::UserIsServiceAccount => c.user_is_service_account.is_none(),
                Field::UserIsSystem => c.user_is_system.is_none(),
                Field::DeviceHostname => c.device_hostname.is_none(),
                Field::DeviceFqdn => c.device_fqdn.is_none(),
                Field::DeviceDomain => c.device_domain.is_none(),
                Field::DeviceNetbios => c.device_netbios.is_none(),
                Field::DeviceAdSite => c.device_ad_site.is_none(),
                Field::DeviceTags => c.device_tags.is_none(),
                Field::DeviceOsVersion => c.device_os_version.is_none(),
                Field::DeviceOsBuild => c.device_os_build.is_none(),
                Field::DeviceOsEdition => c.device_os_edition.is_none(),
                Field::DeviceArch => c.device_arch.is_none(),
                Field::DeviceIsServer => c.device_is_server.is_none(),
                Field::DeviceIsDomainController => c.device_is_domain_controller.is_none(),
                Field::DeviceIsLaptop => c.device_is_laptop.is_none(),
                Field::DeviceIsVdi => c.device_is_vdi.is_none(),
                Field::DeviceIsTerminalServer => c.device_is_terminal_server.is_none(),
                Field::SessionType => c.session_type.is_none(),
                Field::SessionId => c.session_id.is_none(),
                Field::SessionClientHostname => c.session_client_hostname.is_none(),
                Field::SessionClientIp => c.session_client_ip.is_none(),
                Field::SessionIsRemote => c.session_is_remote.is_none(),
                _ => false,
            };
            absent.then_some("missing_runtime_fact")
        }
    };
    if let Some(reason) = reason {
        reasons.insert(reason.to_owned());
        missing.insert(field_name(field).to_owned());
    }
}

fn check_scope(
    scope: &ScopeNeeds,
    snapshot: &FactsSnapshot,
    reasons: &mut BTreeSet<String>,
    missing: &mut BTreeSet<String>,
) {
    const GROUPS: &str = "missing_group_sids";
    const SCOPE: &str = "missing_scope_fact";
    let c = &snapshot.context;
    let dev_id_missing = snapshot
        .device_id
        .as_deref()
        .and_then(|s| s.parse::<palisade_core::Uuid7>().ok())
        .is_none();
    for (flag, reason, fact) in [
        (
            scope.user_groups && c.user_groups.is_none(),
            GROUPS,
            "scope.principals.groups",
        ),
        (
            scope.user_sid && c.user_sid.is_none(),
            SCOPE,
            "scope.principals.user_sid",
        ),
        (
            scope.user_account_name && c.user_account_name.is_none(),
            SCOPE,
            "scope.principals.user_account_name",
        ),
        (scope.local_groups, GROUPS, "scope.principals.local_groups"),
        (scope.cloud_groups, GROUPS, "scope.principals.cloud_groups"),
        (
            scope.principal_set && c.user_groups.is_none(),
            GROUPS,
            "scope.principals.principal_set",
        ),
        (
            scope.non_process_token,
            SCOPE,
            "scope.principals.subject_token",
        ),
        (
            scope.device_id && dev_id_missing,
            SCOPE,
            "scope.devices.device_id",
        ),
        (
            scope.device_hostname && c.device_hostname.is_none() && c.device_fqdn.is_none(),
            SCOPE,
            "scope.devices.hostname",
        ),
        (
            scope.device_groups && c.device_groups.is_none(),
            GROUPS,
            "scope.devices.groups",
        ),
        (
            scope.device_tags && c.device_tags.is_none(),
            SCOPE,
            "scope.devices.tags",
        ),
        (scope.device_other, SCOPE, "scope.devices"),
        (scope.network, SCOPE, "scope.network"),
        (
            scope.sessions && c.session_type.is_none(),
            SCOPE,
            "scope.sessions",
        ),
        (scope.schedule, SCOPE, "scope.schedule"),
        (
            scope.instance_limit,
            SCOPE,
            "scope.max_instances_per_session",
        ),
    ] {
        if flag {
            reasons.insert(reason.to_owned());
            missing.insert(fact.to_owned());
        }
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

    use serde_json::{Value, json};
    use std::collections::BTreeSet;

    use super::{FidelityAccumulator, check_field, field_name};
    use crate::decision::Outcome;
    use crate::model::{
        ControlLevel, EnforcementOverride, Field, Mode, ObjectType, PolicyDocument, RuleSetKind,
    };
    use crate::trace::simulate::{
        FactsSnapshot, FidelityIndex, Simulator, SnapshotPath, SnapshotVolume, mode_source_of,
    };
    use crate::trace::{TraceLevel, TraceOptions};

    fn crit(field: &str, op: &str, val: &str) -> Value {
        json!({"criterion": {"field": field, "operator": op, "values": [val]}})
    }

    fn rule_json(suffix: &str, name: &str, m: Value) -> Value {
        json!({
            "id": format!("01936b2e-8c4a-7b3d-9f21-0a1b2c3e{suffix}"),
            "name": name, "object_types": ["executable"], "match": m, "action": {"type": "allow"}
        })
    }

    fn fidelity_policy() -> crate::validate::ValidatedPolicy {
        let ha = "a".repeat(64);
        let hb = "b".repeat(64);
        let doc = json!({
            "schema_version": "1.0.0",
            "policy": {
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "Fidelity",
                "revision": 1, "mode": "audit", "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"]
            },
            "rule_sets": [{
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Rules", "kind": "allowlist",
                "rules": [
                    rule_json("0001", "group-allow", json!({"all": [crit("hash.sha256", "equals", &ha), crit("user.groups", "member_of", "S-1-5-32-544")]})),
                    rule_json("0002", "var-path-allow", crit("path.full", "wildcard", "%PROGRAMFILES%\\Corp\\*.exe")),
                    rule_json("0003", "signer-allow", crit("signer.publisher", "equals", "Corp Ltd")),
                    rule_json("0004", "cmdline-allow", json!({"all": [crit("hash.sha256", "equals", &hb), crit("process.command_line", "contains", "--safe")]})),
                ]
            }]
        });
        PolicyDocument::from_json(&doc.to_string())
            .unwrap()
            .validate()
            .unwrap()
    }

    fn event(id: &str) -> FactsSnapshot {
        serde_json::from_value(json!({"event_id": id, "object_type": "executable"})).unwrap()
    }

    fn single_rule_doc(m: Value) -> PolicyDocument {
        let mut doc = fidelity_policy().document().clone();
        doc.rule_sets[0].rules.truncate(1);
        doc.rule_sets[0].rules[0].match_ = serde_json::from_value(m).unwrap();
        doc
    }

    #[test]
    fn flags_missing_group_sids_path_vars_signer_and_process_context_and_clears_when_present() {
        let policy = fidelity_policy();
        let (index, sim) = (
            FidelityIndex::new(&policy),
            Simulator::new(&policy).unwrap(),
        );
        let mut sparse = event("ev-sparse");
        sparse
            .facts
            .values
            .insert(Field::HashSha256, "a".repeat(64));
        sparse.facts.path = Some(SnapshotPath {
            path: "C:\\Program Files\\Corp\\tool.exe".to_owned(),
            alias: None,
            short_name_unresolved: false,
            fold_unknown: false,
            user_writable: Some(false),
            volume: Some(SnapshotVolume::Fixed),
        });

        let trace = sim
            .trace(&sparse, &TraceOptions::at(TraceLevel::Full))
            .unwrap();
        assert_eq!(
            trace.decision.as_ref().unwrap().outcome(),
            Outcome::AllowedAudit
        );
        assert_eq!(
            mode_source_of(&policy, &sparse, trace.decision.as_ref()),
            "policy_mode"
        );

        let flagged = index.check_with_trace(&sparse, &trace);
        for (name, reason) in [
            ("group-allow", "missing_group_sids"),
            ("var-path-allow", "unresolved_path_variable"),
            ("signer-allow", "unverified_signer_details"),
            ("cmdline-allow", "missing_process_context"),
        ] {
            let r = flagged.iter().find(|r| r.rule_name == name).unwrap();
            assert!(r.reasons.iter().any(|s| s == reason), "{name}");
        }

        let mut rich = sparse;
        rich.event_id = "ev-rich".to_owned();
        rich.variables.insert(
            "PROGRAMFILES".to_owned(),
            vec!["C:\\Program Files".to_owned()],
        );
        rich.facts.signers = Some(vec![
            serde_json::from_value(
                json!({"status": "valid", "catalog": false, "publisher": "Other"}),
            )
            .unwrap(),
        ]);
        rich.context.user_groups = Some(vec!["S-1-5-32-544".to_owned()]);
        rich.context.process_command_line = Some("tool.exe --safe".to_owned());

        let rich_trace = sim
            .trace(&rich, &TraceOptions::at(TraceLevel::Full))
            .unwrap();
        assert_eq!(
            rich_trace.decision.as_ref().unwrap().outcome(),
            Outcome::Allowed
        );
        assert!(index.check_with_trace(&rich, &rich_trace).is_empty());
    }

    #[test]
    fn replay_distinguishes_unrecorded_scope_from_known_empty_memberships() {
        let mut doc = single_rule_doc(crit("hash.sha256", "equals", &"a".repeat(64)));
        doc.rule_sets[0].rules[0].scope = Some(serde_json::from_value(json!({
            "subject": "session_user",
            "principals": {
                "include": [
                    {"well_known": "administrators"}, {"directory_group": {"sid": "S-1-5-32-544"}},
                    {"local_group": "admins"},
                    {"cloud_group": {"tenant_id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "object_id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002"}}
                ],
                "exclude": [{"user_pattern": "CORP\\svc_*"}]
            },
            "devices": {"include": [
                {"device_id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d1111"}, {"hostname_pattern": "HQ-*"},
                {"directory_computer_group": "S-1-5-32-544"}, {"tag": "HQ"}, {"ou": {"dn": "OU=HQ,DC=corp,DC=example"}}
            ]},
            "network": {"include": [{"cidr": "10.0.0.0/8"}]},
            "sessions": {"types": ["rdp"]},
            "schedule": {"dates": [{"from": "2026-01-01", "to": "2026-01-31"}]},
            "max_instances_per_session": 2
        })).unwrap());
        let index = FidelityIndex::new(&doc.validate().unwrap());
        let mut recorded = event("empty");
        let gap = &index.check_snapshot(&recorded)[0];
        assert_eq!(gap.reasons, ["missing_group_sids", "missing_scope_fact"]);
        assert_eq!(
            gap.missing_facts,
            [
                "scope.devices",
                "scope.devices.device_id",
                "scope.devices.groups",
                "scope.devices.hostname",
                "scope.devices.tags",
                "scope.max_instances_per_session",
                "scope.network",
                "scope.principals.cloud_groups",
                "scope.principals.groups",
                "scope.principals.local_groups",
                "scope.principals.subject_token",
                "scope.principals.user_account_name",
                "scope.principals.user_sid",
                "scope.schedule",
                "scope.sessions",
            ]
        );
        recorded.device_id = Some("01936b2e-8c4a-7b3d-9f21-0a1b2c3d1111".into());
        recorded.context = serde_json::from_value(json!({
            "user_sid": "S-1-5-18", "user_account_name": "SYSTEM", "user_groups": [],
            "device_fqdn": "hq-01.corp.example", "device_tags": [], "device_groups": [], "session_type": "rdp"
        })).unwrap();
        assert_eq!(
            index.check_snapshot(&recorded)[0].missing_facts,
            [
                "scope.devices",
                "scope.max_instances_per_session",
                "scope.network",
                "scope.principals.cloud_groups",
                "scope.principals.local_groups",
                "scope.principals.subject_token",
                "scope.schedule",
            ]
        );
    }

    #[test]
    fn signer_thumbprints_and_tbs_require_the_recorded_certificate_details() {
        let doc = single_rule_doc(json!({"all": [
            crit("signer.leaf_thumbprint_sha1", "equals", &"1".repeat(40)),
            crit("signer.tbs_hash", "equals", &"2".repeat(64)),
        ]}));
        let index = FidelityIndex::new(&doc.validate().unwrap());
        let mut signed = event("signed");
        signed.facts.signers = Some(vec![
            serde_json::from_value(
                json!({"status": "valid", "publisher": "Corp", "catalog": false}),
            )
            .unwrap(),
        ]);
        assert_eq!(
            index.check_snapshot(&signed)[0].missing_facts,
            ["signer.leaf_thumbprint_sha1", "signer.tbs_hash"]
        );
        signed.facts.signers.as_mut().unwrap()[0].leaf_thumbprint_sha1 = Some("1".repeat(40));
        assert_eq!(
            index.check_snapshot(&signed)[0].missing_facts,
            ["signer.tbs_hash"]
        );
        signed.facts.signers.as_mut().unwrap()[0].leaf_tbs_hash = Some("2".repeat(64));
        assert!(index.check_snapshot(&signed).is_empty());
    }

    #[test]
    fn replay_distinguishes_recorded_false_or_empty_context_from_absent_fields() {
        let sparse = event("sparse");
        for (field, key, value) in [
            (Field::UserSid, "user_sid", json!("S-1-5-18")),
            (Field::UserName, "user_upn", json!("user@corp.example")),
            (Field::UserGroups, "user_groups", json!([])),
            (
                Field::UserPrimaryGroup,
                "user_primary_group",
                json!("S-1-5-32-545"),
            ),
            (Field::UserIsAdmin, "user_is_admin", json!(false)),
            (Field::UserIsElevated, "user_is_elevated", json!(false)),
            (
                Field::UserIsServiceAccount,
                "user_is_service_account",
                json!(false),
            ),
            (Field::UserIsSystem, "user_is_system", json!(false)),
            (
                Field::UserIntegrityLevel,
                "user_integrity_level",
                json!("medium"),
            ),
            (
                Field::ProcessArgv,
                "process_command_line",
                json!("tool.exe"),
            ),
            (Field::DeviceHostname, "device_hostname", json!("hq-01")),
            (
                Field::DeviceFqdn,
                "device_fqdn",
                json!("hq-01.corp.example"),
            ),
            (Field::DeviceDomain, "device_domain", json!("CORP")),
            (Field::DeviceNetbios, "device_netbios", json!("HQ-01")),
            (Field::DeviceAdSite, "device_ad_site", json!("HQ")),
            (Field::DeviceTags, "device_tags", json!([])),
            (Field::DeviceGroups, "device_groups", json!([])),
            (Field::DeviceOsVersion, "device_os_version", json!("10.0")),
            (Field::DeviceOsBuild, "device_os_build", json!(25000)),
            (Field::DeviceOsEdition, "device_os_edition", json!("Pro")),
            (Field::DeviceArch, "device_arch", json!("x64")),
            (Field::DeviceIsServer, "device_is_server", json!(false)),
            (
                Field::DeviceIsDomainController,
                "device_is_domain_controller",
                json!(false),
            ),
            (Field::DeviceIsLaptop, "device_is_laptop", json!(false)),
            (Field::DeviceIsVdi, "device_is_vdi", json!(false)),
            (
                Field::DeviceIsTerminalServer,
                "device_is_terminal_server",
                json!(false),
            ),
            (Field::SessionType, "session_type", json!("console")),
            (Field::SessionId, "session_id", json!(0)),
            (
                Field::SessionClientHostname,
                "session_client_hostname",
                json!("hq-01"),
            ),
            (
                Field::SessionClientIp,
                "session_client_ip",
                json!("192.0.2.1"),
            ),
            (Field::SessionIsRemote, "session_is_remote", json!(false)),
        ] {
            let (mut reasons, mut missing) = (BTreeSet::new(), BTreeSet::new());
            check_field(field, true, &sparse, &mut reasons, &mut missing);
            assert_eq!(reasons.len(), 1, "{key}");
            assert_eq!(missing, BTreeSet::from([field_name(field).to_owned()]));
            let mut recorded = event("recorded");
            recorded.context = serde_json::from_value(json!({(key): value})).unwrap();
            reasons.clear();
            missing.clear();
            check_field(field, true, &recorded, &mut reasons, &mut missing);
            assert!(reasons.is_empty() && missing.is_empty(), "{key}");
        }
    }

    #[test]
    fn partial_batch_reports_union_facts_and_count_only_affected_events() {
        let policy = fidelity_policy();
        let (sim, index) = (
            Simulator::new(&policy).unwrap(),
            FidelityIndex::new(&policy),
        );
        let mut totals = FidelityAccumulator::default();
        totals.tally(&index, &event("first"));

        let mut second = event("second");
        second.facts.signers = Some(vec![]);
        second.context.user_groups = Some(vec![]);
        let trace = sim
            .trace(&second, &TraceOptions::at(TraceLevel::Full))
            .unwrap();
        totals.merge_rules(&index, &index.check_with_trace(&second, &trace));

        let mut library = event("library");
        library.object_type = ObjectType::Library;
        totals.tally(&index, &library);

        let warnings = totals.finish(&index);
        let grouped: Vec<_> = warnings
            .iter()
            .map(|w| (w.rule_name.as_str(), w.affected_events))
            .collect();
        assert_eq!(
            grouped,
            [
                ("var-path-allow", 2),
                ("cmdline-allow", 2),
                ("group-allow", 1),
                ("signer-allow", 1)
            ]
        );
        assert_eq!(warnings[0].missing_facts, ["%PROGRAMFILES%", "path.full"]);
    }

    #[test]
    fn replay_reports_the_rule_or_set_that_changed_enforcement() {
        let mut base = single_rule_doc(crit("hash.sha256", "equals", &"a".repeat(64)));
        base.policy.mode = Mode::Enforce;
        base.rule_sets[0].kind = RuleSetKind::Blocklist;
        let mut allowed = base.rule_sets[0].clone();
        allowed.id = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d1234".parse().unwrap();
        allowed.kind = RuleSetKind::Allowlist;
        allowed.name = "Approved hashes".into();
        allowed.rules[0].id = "01936b2e-8c4a-7b3d-9f21-0a1b2c3e1234".parse().unwrap();
        base.rule_sets[0].rules[0].action =
            serde_json::from_value(json!({"type": "deny"})).unwrap();
        base.policy.rule_sets.push(allowed.id);
        base.rule_sets.push(allowed);

        let mut snapshot = event("blocked-file");
        snapshot
            .facts
            .values
            .insert(Field::HashSha256, "a".repeat(64));
        use EnforcementOverride::{AlwaysEnforce, Inherit, NeverEnforce};
        for (mandatory, set_mode, override_, source, outcome) in [
            (false, None, Inherit, "policy_mode", Outcome::Blocked),
            (
                false,
                Some(Mode::Audit),
                Inherit,
                "rule_set_override",
                Outcome::AllowedAudit,
            ),
            (
                false,
                Some(Mode::Audit),
                AlwaysEnforce,
                "rule_override",
                Outcome::Blocked,
            ),
            (
                false,
                None,
                NeverEnforce,
                "rule_override",
                Outcome::AllowedAudit,
            ),
            (
                true,
                None,
                AlwaysEnforce,
                "mandatory_deny",
                Outcome::Blocked,
            ),
        ] {
            let mut doc = base.clone();
            doc.rule_sets[0].mandatory = mandatory;
            doc.rule_sets[0].mode_override = set_mode;
            doc.rule_sets[0].rules[0].enforcement_override = override_;
            let policy = doc.validate().unwrap();
            let trace = Simulator::new(&policy)
                .unwrap()
                .trace(&snapshot, &TraceOptions::at(TraceLevel::Full))
                .unwrap();
            let decision = trace.decision.as_ref().unwrap();
            assert!(decision.matched_rule().is_some(), "{source}");
            assert_eq!(decision.outcome(), outcome, "{source}");
            assert_eq!(mode_source_of(&policy, &snapshot, Some(decision)), source);
        }
    }

    #[test]
    fn recorded_device_and_policy_overrides_explain_no_match_decisions() {
        let mut doc = fidelity_policy().document().clone();
        doc.policy.mode_options.mode_disconnected = Some(Mode::Enforce);
        doc.policy
            .mode_options
            .mode_by_type
            .insert(ObjectType::Installer, Mode::Monitor);
        doc.policy.settings.dll_control = ControlLevel::Off;
        let policy = doc.validate().unwrap();
        let sim = Simulator::new(&policy).unwrap();

        for (object_type, state, expected) in [
            ("executable", json!({}), "policy_mode"),
            ("executable", json!({"mode": "enforce"}), "device_mode"),
            ("executable", json!({"disconnected": true}), "disconnected"),
            (
                "executable",
                json!({"session": "audit", "mode": "enforce"}),
                "override_session",
            ),
            (
                "executable",
                json!({"session": "audit", "lockdown": true}),
                "lockdown",
            ),
            ("installer", json!({}), "object_type"),
            ("library", json!({}), "control_level"),
        ] {
            let snapshot = serde_json::from_value(
                json!({"event_id": expected, "object_type": object_type, "device_state": state}),
            )
            .unwrap();
            let trace = sim
                .trace(&snapshot, &TraceOptions::at(TraceLevel::Full))
                .unwrap();
            assert_eq!(
                mode_source_of(&policy, &snapshot, trace.decision.as_ref()),
                expected
            );
        }
    }
}
