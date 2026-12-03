//! Validation of a hierarchy snapshot (#37).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use super::limits::{
    MAX_ASSIGNMENTS_PER_NODE, MAX_GROUP_DEPTH, MAX_NODES, MAX_POLICIES, MAX_REFS_PER_NODE,
    MAX_SUPPRESSIONS_PER_NODE, MAX_UNKNOWN_SCOPE_VALUES,
};
use super::placement::{self, PlacementRule};
use super::{
    Builtin, HierarchyCode, HierarchyDocument, HierarchyError, LevelOrder, ModeMerge, Node, NodeId,
    NodeKind, TenantOptions, herr,
};
use crate::library::{
    Catalogue, Library, LibraryCode, LibraryContent, LibraryError, LibraryId, LibraryRef, Pin,
    Realm, Version, Visibility, name_problem, refs_in,
};
use crate::model::{
    GovernanceSettings, Metadata, Mode, ModeOptions, PerfExclusions, PerfSettings, Policy,
    PolicyDocument, PolicyId, PolicySettings, PrecedenceModel, PrecedenceOptions, RuleSet,
    UnknownPolicy,
};
use crate::schema;
use crate::validate::{ErrorCode, Severity};

#[derive(Clone, Debug)]
pub(crate) struct NodeInfo {
    pub(crate) node: Node,
    pub(crate) index: usize,
    pub(crate) tenant: Option<NodeId>,
}

impl NodeInfo {
    pub(crate) const fn visibility(&self) -> Visibility {
        match self.tenant {
            Some(t) => Visibility::Tenant(t),
            None => Visibility::Global,
        }
    }
    pub(crate) fn path(&self) -> String {
        format!("/nodes/{}", self.index)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PolicyInfo {
    pub(crate) index: usize,
    pub(crate) realm: Realm,
    pub(crate) document: PolicyDocument,
    pub(crate) used: BTreeSet<Version>,
    pub(crate) refs: BTreeSet<LibraryId>,
}

#[derive(Clone, Debug)]
pub(crate) struct RuleSetInfo {
    pub(crate) rule_set: RuleSet,
    pub(crate) used: BTreeSet<Version>,
}

/// A hierarchy snapshot that passed validation via [`HierarchyDocument::validate`].
#[derive(Clone, Debug)]
pub struct ValidatedHierarchy {
    pub(crate) revision: u64,
    pub(crate) nodes: BTreeMap<NodeId, NodeInfo>,
    pub(crate) global: Option<NodeId>,
    pub(crate) unassigned: BTreeMap<NodeId, NodeId>,
    pub(crate) policies: BTreeMap<PolicyId, PolicyInfo>,
    pub(crate) catalogue: Catalogue,
    pub(crate) rule_sets: BTreeMap<Version, RuleSetInfo>,
    pub(crate) library_index: BTreeMap<Version, usize>,
    pub(crate) placement: BTreeMap<NodeId, Vec<PlacementRule>>,
}

fn settings_schema_props() -> serde_json::Map<String, serde_json::Value> {
    schemars::generate::SchemaSettings::draft2020_12()
        .into_generator()
        .into_root_schema_for::<PolicySettings>()
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .cloned()
        .unwrap_or_default()
}

pub(crate) fn setting_keys() -> &'static BTreeSet<String> {
    static KEYS: OnceLock<BTreeSet<String>> = OnceLock::new();
    KEYS.get_or_init(|| settings_schema_props().keys().cloned().collect())
}

pub(crate) const MODE_OPTION_LOCKS: [&str; 3] = [
    "mode_options.mode_disconnected",
    "mode_options.disconnected_after_secs",
    "mode_options.mode_by_type",
];

pub(crate) fn default_settings() -> &'static serde_json::Value {
    static DEFAULT: OnceLock<serde_json::Value> = OnceLock::new();
    DEFAULT.get_or_init(|| {
        let mut value = serde_json::to_value(PolicySettings::default()).unwrap_or_default();
        if let Some(map) = value.as_object_mut() {
            for (key, prop) in settings_schema_props() {
                if map.contains_key(&key) {
                    continue;
                }
                let empty = match prop.get("type").and_then(serde_json::Value::as_str) {
                    Some("array") => serde_json::json!([]),
                    Some("object") => serde_json::json!({}),
                    _ => continue,
                };
                map.insert(key, empty);
            }
        }
        value
    })
}

pub(crate) fn setting_problem(key: &str, value: &serde_json::Value) -> Option<String> {
    if !setting_keys().contains(key) {
        return Some(format!("`{key}` is not a policy setting"));
    }
    let mut map = serde_json::Map::new();
    map.insert(key.to_owned(), value.clone());
    serde_json::from_value::<PolicySettings>(serde_json::Value::Object(map))
        .err()
        .map(|e| format!("not a valid value for `{key}`: {e}"))
}

const fn realm_vis(realm: Realm) -> Visibility {
    match realm {
        Realm::Global => Visibility::Global,
        Realm::Tenant(t) => Visibility::Tenant(t),
    }
}

fn lib_errors(
    prefix: &str,
    errors: Vec<LibraryError>,
) -> impl Iterator<Item = HierarchyError> + '_ {
    errors.into_iter().map(move |e| {
        herr(
            HierarchyCode::Library(e.code),
            format!("{prefix}{}", e.path),
            e.message,
        )
    })
}

impl HierarchyDocument {
    /// Validates the hierarchy snapshot, libraries, policies, placement rules, and effective policies.
    pub fn validate(self) -> Result<ValidatedHierarchy, Vec<HierarchyError>> {
        let mut errors = Vec::new();
        if !self.schema_version.is_readable_by(schema::CURRENT) {
            errors.push(herr(
                HierarchyCode::UnsupportedSchemaVersion,
                "/schema_version",
                format!(
                    "schema version {} is not readable by a {} reader",
                    self.schema_version,
                    schema::CURRENT
                ),
            ));
        }
        for (key, len, max) in [
            ("/nodes", self.nodes.len(), MAX_NODES),
            ("/policies", self.policies.len(), MAX_POLICIES),
        ] {
            if len > max {
                errors.push(herr(
                    HierarchyCode::TooMany,
                    key,
                    format!("{len} entries; at most {max} are allowed"),
                ));
                return Err(errors);
            }
        }
        let library_index = library_positions(&self.libraries);
        let catalogue = match Catalogue::new(self.libraries.clone()) {
            Ok(c) => Some(c),
            Err(e) => {
                errors.extend(lib_errors("", e));
                None
            }
        };
        let nodes = check_nodes(&self.nodes, &mut errors);
        let tenants: BTreeSet<NodeId> = nodes
            .values()
            .filter(|n| n.node.kind == NodeKind::Tenant)
            .map(|n| n.node.id)
            .collect();
        for (i, lib) in self.libraries.iter().enumerate() {
            if let Realm::Tenant(t) = lib.realm
                && !tenants.contains(&t)
            {
                errors.push(herr(
                    HierarchyCode::UnknownNode,
                    format!("/libraries/{i}/realm"),
                    format!("tenant {t} does not exist"),
                ));
            }
        }
        let (policies, rule_sets) = match &catalogue {
            Some(c) => (
                check_policies(&self.policies, &tenants, c, &mut errors),
                check_rule_set_libraries(&self.libraries, c, &mut errors),
            ),
            None => (BTreeMap::new(), BTreeMap::new()),
        };
        if let Some(c) = &catalogue {
            for info in nodes.values() {
                check_node_refs(info, &policies, c, &mut errors);
            }
        }
        let placement = placement::check(&self.placement, &nodes, &mut errors);
        errors.extend(unknown_scope_bounds(&nodes, &policies));
        if !errors.is_empty() {
            return Err(errors);
        }
        let global = nodes
            .values()
            .find(|n| n.node.kind == NodeKind::Global)
            .map(|n| n.node.id);
        let unassigned = nodes
            .values()
            .filter(|n| n.node.builtin == Some(Builtin::Unassigned))
            .filter_map(|n| n.tenant.map(|t| (t, n.node.id)))
            .collect();
        let validated = ValidatedHierarchy {
            revision: self.revision,
            global,
            unassigned,
            nodes,
            policies,
            catalogue: catalogue.unwrap_or_default(),
            rule_sets,
            library_index,
            placement,
        };
        let mut seen = BTreeSet::new();
        for info in validated.nodes.values() {
            let structural = matches!(
                info.node.kind,
                NodeKind::Global | NodeKind::Tenant | NodeKind::Group
            ) && info.node.builtin != Some(Builtin::Unmanaged);
            if !structural || !configures(info) {
                continue;
            }
            if let Err(found) = validated.check_effective_at(info.node.id) {
                for mut e in found {
                    if e.path.starts_with("/effective") {
                        e.message = format!(
                            "in the effective policy of `{}`: {}",
                            info.node.name, e.message
                        );
                        e.path = format!("{}{}", info.path(), e.path);
                    }
                    if seen.insert((e.code, e.path.clone(), e.message.clone())) {
                        errors.push(e);
                    }
                }
            }
        }
        if errors.is_empty() {
            Ok(validated)
        } else {
            Err(errors)
        }
    }
}

fn unknown_scope_bounds(
    nodes: &BTreeMap<NodeId, NodeInfo>,
    policies: &BTreeMap<PolicyId, PolicyInfo>,
) -> Vec<HierarchyError> {
    let size = |p: &PolicyInfo| {
        usize::from(p.document.policy.scope.is_some()) + p.document.policy.unknown.scopes.len()
    };
    let own = |info: &NodeInfo| -> Vec<(usize, String)> {
        let mut out = Vec::new();
        let mut add = |n: &NodeInfo, via: &str| {
            for a in &n.node.assignments {
                if let Some(p) = policies.get(&a.policy) {
                    let s = size(p);
                    if s > 0 {
                        out.push((
                            s,
                            format!(
                                "policy `{}` on `{}`{via} ({s})",
                                p.document.policy.name, n.node.name
                            ),
                        ));
                    }
                }
            }
        };
        add(info, "");
        if let Some(t) = info.node.template.and_then(|t| nodes.get(&t)) {
            add(t, &format!(" (template of `{}`)", info.node.name));
        }
        out
    };
    let own_total = |info: &NodeInfo| own(info).iter().map(|(s, _)| s).sum::<usize>();
    let mut dynamic: BTreeMap<NodeId, Vec<(usize, String)>> = BTreeMap::new();
    for info in nodes.values() {
        if info.node.kind == NodeKind::DynamicGroup
            && let Some(t) = info.tenant
        {
            dynamic.entry(t).or_default().extend(
                own(info)
                    .into_iter()
                    .map(|(s, d)| (s, format!("dynamic group: {d}"))),
            );
        }
    }
    let dynamic_total = |info: &NodeInfo| {
        info.tenant
            .and_then(|t| dynamic.get(&t))
            .map_or(0, |d| d.iter().map(|(s, _)| s).sum::<usize>())
    };
    let mut chain: BTreeMap<NodeId, usize> = BTreeMap::new();
    for id in nodes.keys() {
        let (mut path, mut at, mut base) = (Vec::new(), Some(*id), 0);
        while let Some(n) = at {
            if let Some(&t) = chain.get(&n) {
                base = t;
                break;
            }
            if path.contains(&n) || path.len() > nodes.len() {
                break;
            }
            path.push(n);
            at = nodes.get(&n).and_then(|i| i.node.parent);
        }
        for n in path.into_iter().rev() {
            base += nodes.get(&n).map_or(0, own_total);
            chain.insert(n, base);
        }
    }
    let bound =
        |info: &NodeInfo| chain.get(&info.node.id).copied().unwrap_or(0) + dynamic_total(info);
    let mut errors = Vec::new();
    for info in nodes.values() {
        if !matches!(
            info.node.kind,
            NodeKind::Global | NodeKind::Tenant | NodeKind::Group | NodeKind::Device
        ) {
            continue;
        }
        let total = bound(info);
        if total <= MAX_UNKNOWN_SCOPE_VALUES
            || info
                .node
                .parent
                .and_then(|p| nodes.get(&p))
                .is_some_and(|p| bound(p) > MAX_UNKNOWN_SCOPE_VALUES)
        {
            continue;
        }
        let (mut parts, mut at, mut steps) = (Vec::new(), Some(info), 0);
        while let Some(n) = at {
            parts.extend(own(n));
            steps += 1;
            if steps > MAX_GROUP_DEPTH + 3 {
                break;
            }
            at = n.node.parent.and_then(|p| nodes.get(&p));
        }
        if let Some(t) = info.tenant {
            parts.extend(dynamic.get(&t).cloned().unwrap_or_default());
        }
        parts.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let largest: Vec<&str> = parts.iter().take(5).map(|(_, d)| d.as_str()).collect();
        errors.push(herr(
            HierarchyCode::TooMany,
            format!("{}/assignments", info.path()),
            format!(
                "a device at `{}` could receive up to {total} unknown-application scope values (each policy's `scope` and `unknown.scopes`, over its layers and every dynamic group of its tenant); at most {MAX_UNKNOWN_SCOPE_VALUES} are allowed. This is an upper bound, because a device's dynamic groups are only known when its policy is computed. Largest: {}. Slim or consolidate these policies, especially dynamic-group ones",
                info.node.name,
                largest.join("; ")
            ),
        ));
    }
    errors
}

fn has_config(n: &Node) -> bool {
    n.template.is_some()
        || !n.assignments.is_empty()
        || !n.rule_sets.is_empty()
        || !n.categories.is_empty()
        || !n.suppress_inherited.is_empty()
        || !n.settings.is_empty()
        || !n.locked_settings.is_empty()
        || n.mode.is_some()
        || n.lock_mode
        || n.precedence.is_some()
}

fn configures(info: &NodeInfo) -> bool {
    info.node.kind != NodeKind::Group || info.node.builtin.is_some() || has_config(&info.node)
}

fn library_positions(libraries: &[Library]) -> BTreeMap<Version, usize> {
    let mut out = BTreeMap::new();
    for (i, lib) in libraries.iter().enumerate() {
        out.entry((lib.id, lib.version)).or_insert(i);
    }
    out
}

fn check_nodes(input: &[Node], errors: &mut Vec<HierarchyError>) -> BTreeMap<NodeId, NodeInfo> {
    let mut by_id = BTreeMap::new();
    for (i, n) in input.iter().enumerate() {
        let base = format!("/nodes/{i}");
        if let Some(problem) = name_problem(&n.name) {
            errors.push(herr(
                HierarchyCode::InvalidName,
                format!("{base}/name"),
                problem,
            ));
        }
        if let Some(first) = by_id.insert(n.id, i) {
            by_id.insert(n.id, first);
            errors.push(herr(
                HierarchyCode::DuplicateId,
                format!("{base}/id"),
                format!("node ID {} is already used by /nodes/{first}", n.id),
            ));
        }
    }
    let kind_of = |id: &NodeId| by_id.get(id).map(|&i| &input[i]);

    let globals = input.iter().filter(|n| n.kind == NodeKind::Global).count();
    if globals != 1 {
        errors.push(herr(
            HierarchyCode::InvalidParent,
            "/nodes",
            format!("a snapshot has exactly one `global` node; found {globals}"),
        ));
    }

    for (i, n) in input.iter().enumerate() {
        let base = format!("/nodes/{i}");
        match (n.kind, n.parent) {
            (NodeKind::Global, None) => {}
            (NodeKind::Global, Some(_)) => errors.push(herr(
                HierarchyCode::InvalidParent,
                format!("{base}/parent"),
                "the global node has no parent",
            )),
            (kind, None) => errors.push(herr(
                HierarchyCode::InvalidParent,
                format!("{base}/parent"),
                format!("a `{}` node needs a parent", kind.as_str()),
            )),
            (kind, Some(p)) => match kind_of(&p) {
                None => errors.push(herr(
                    HierarchyCode::UnknownNode,
                    format!("{base}/parent"),
                    format!("node {p} does not exist"),
                )),
                Some(parent) => {
                    let ok = match kind {
                        NodeKind::Tenant => parent.kind == NodeKind::Global,
                        NodeKind::Group => {
                            matches!(parent.kind, NodeKind::Tenant | NodeKind::Group)
                                && parent.builtin.is_none()
                        }
                        NodeKind::Device => {
                            parent.kind == NodeKind::Group
                                && parent.builtin != Some(Builtin::Staging)
                        }
                        NodeKind::DynamicGroup => parent.kind == NodeKind::Tenant,
                        NodeKind::Template => {
                            matches!(parent.kind, NodeKind::Global | NodeKind::Tenant)
                        }
                        NodeKind::Global => true,
                    };
                    if !ok {
                        let why = match kind {
                            NodeKind::Tenant => "a tenant's parent is the global node",
                            NodeKind::Group => {
                                "a group's parent is a tenant or a group that is not built in"
                            }
                            NodeKind::Device => {
                                "a device's parent is its primary group, which cannot be `staging`"
                            }
                            NodeKind::DynamicGroup => "a dynamic group's parent is its tenant",
                            _ => "a template's parent is the global node or a tenant",
                        };
                        errors.push(herr(
                            HierarchyCode::InvalidParent,
                            format!("{base}/parent"),
                            format!("`{}` is a `{}`; {why}", parent.name, parent.kind.as_str()),
                        ));
                    }
                }
            },
        }
        check_fields(&base, n, errors);
    }

    let (mut cyclic, mut done, mut reported) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for n in input {
        let (mut walk, mut on_walk, mut at) = (Vec::new(), BTreeMap::new(), Some(n.id));
        while let Some(id) = at {
            if done.contains(&id) {
                break;
            }
            if let Some(&start) = on_walk.get(&id) {
                let mut cycle = walk[start..].to_vec();
                let min = cycle
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, v)| **v)
                    .map_or(0, |(i, _)| i);
                cycle.rotate_left(min);
                cyclic.extend(cycle.iter().copied());
                if reported.insert(cycle.clone()) {
                    let mut names: Vec<String> = cycle
                        .iter()
                        .filter_map(&kind_of)
                        .map(|c| format!("`{}`", c.name))
                        .collect();
                    if let Some(first) = names.first().cloned() {
                        names.push(first);
                    }
                    let i = by_id.get(&cycle[0]).copied().unwrap_or(0);
                    errors.push(herr(
                        HierarchyCode::NodeCycle,
                        format!("/nodes/{i}/parent"),
                        format!("parents form a cycle: {}", names.join(" -> ")),
                    ));
                }
                break;
            }
            on_walk.insert(id, walk.len());
            walk.push(id);
            at = kind_of(&id).and_then(|n| n.parent);
        }
        done.extend(walk);
    }

    let (mut placed, mut out) = (BTreeMap::new(), BTreeMap::new());
    let mut builtins: BTreeMap<(NodeId, Builtin), Vec<usize>> = BTreeMap::new();
    for (i, n) in input.iter().enumerate() {
        if cyclic.contains(&n.id) || by_id.get(&n.id) != Some(&i) {
            continue;
        }
        let (tenant, group_depth) = place_of(n.id, &kind_of, &cyclic, &mut placed);
        if n.kind == NodeKind::Group && group_depth > MAX_GROUP_DEPTH {
            errors.push(herr(
                HierarchyCode::GroupTooDeep,
                format!("/nodes/{i}/parent"),
                format!("group `{}` is nested {group_depth} deep below its tenant; at most {MAX_GROUP_DEPTH} is allowed", n.name),
            ));
        }
        if let Some(b) = n.builtin {
            match (n.kind, n.parent.and_then(|p| kind_of(&p)).map(|p| p.kind)) {
                (NodeKind::Group, Some(NodeKind::Tenant)) => {
                    if let Some(t) = tenant {
                        builtins.entry((t, b)).or_default().push(i);
                    }
                }
                _ => errors.push(herr(
                    HierarchyCode::InvalidBuiltin,
                    format!("/nodes/{i}/builtin"),
                    "a built-in group is a group directly below its tenant",
                )),
            }
        }
        out.insert(
            n.id,
            NodeInfo {
                node: n.clone(),
                index: i,
                tenant,
            },
        );
    }
    for info in out.values().filter(|n| n.node.kind == NodeKind::Tenant) {
        for b in [Builtin::Unassigned, Builtin::Unmanaged, Builtin::Staging] {
            let found = builtins
                .get(&(info.node.id, b))
                .map_or(&[][..], Vec::as_slice);
            let required = b == Builtin::Unassigned;
            if found.len() > 1 || (required && found.is_empty()) {
                errors.push(herr(
                    HierarchyCode::InvalidBuiltin,
                    info.path(),
                    format!(
                        "tenant `{}` has {} `{}` groups; it needs {}",
                        info.node.name,
                        found.len(),
                        b.as_str(),
                        if required {
                            "exactly one"
                        } else {
                            "at most one"
                        }
                    ),
                ));
            }
        }
    }
    for info in out.values() {
        let Some(t) = info.node.template else {
            continue;
        };
        let problem = match out.get(&t) {
            None => Some(format!("node {t} does not exist")),
            Some(target) if target.node.kind != NodeKind::Template => {
                Some(format!("`{}` is not a template", target.node.name))
            }
            Some(_) if info.node.kind == NodeKind::Template => {
                Some("a template cannot link to another template".to_owned())
            }
            Some(_) if info.node.kind == NodeKind::Global => {
                Some("the global node cannot link to a template".to_owned())
            }
            Some(target) if target.tenant.is_some() && target.tenant != info.tenant => Some(
                format!("template `{}` belongs to another tenant", target.node.name),
            ),
            Some(_) => None,
        };
        if let Some(problem) = problem {
            errors.push(herr(
                HierarchyCode::InvalidTemplate,
                format!("{}/template", info.path()),
                problem,
            ));
        }
    }
    let global_options = out
        .values()
        .find(|n| n.node.kind == NodeKind::Global)
        .and_then(|n| n.node.tenant_options);
    for info in out.values() {
        if info.node.kind != NodeKind::Group || info.node.precedence.is_none() {
            continue;
        }
        let tenant_options = info
            .tenant
            .and_then(|t| out.get(&t))
            .and_then(|t| t.node.tenant_options);
        let allowed = tenant_options
            .and_then(|o| o.allow_group_precedence)
            .or_else(|| global_options.and_then(|o| o.allow_group_precedence))
            .unwrap_or(false);
        if !allowed {
            errors.push(herr(
                HierarchyCode::PrecedenceNotAllowed,
                format!("{}/precedence", info.path()),
                format!("group `{}` sets a precedence model, but its tenant does not allow groups to (`tenant_options.allow_group_precedence`)", info.node.name),
            ));
        }
    }
    out
}

fn place_of<'n>(
    id: NodeId,
    kind_of: &impl Fn(&NodeId) -> Option<&'n Node>,
    cyclic: &BTreeSet<NodeId>,
    placed: &mut BTreeMap<NodeId, (Option<NodeId>, usize)>,
) -> (Option<NodeId>, usize) {
    let (mut chain, mut at, mut known) = (Vec::new(), Some(id), (None, 0usize));
    while let Some(i) = at {
        if let Some(&p) = placed.get(&i) {
            known = p;
            break;
        }
        let Some(node) = kind_of(&i) else { break };
        if cyclic.contains(&i) {
            break;
        }
        chain.push(node);
        if node.kind == NodeKind::Tenant {
            break;
        }
        at = node.parent;
    }
    for node in chain.into_iter().rev() {
        known = match node.kind {
            NodeKind::Tenant => (Some(node.id), 0),
            NodeKind::Group => (known.0, known.1.saturating_add(1)),
            _ => known,
        };
        placed.insert(node.id, known);
    }
    known
}

fn check_fields(base: &str, n: &Node, errors: &mut Vec<HierarchyError>) {
    if n.mode == Some(Mode::Disabled) {
        errors.push(herr(
            HierarchyCode::Policy(ErrorCode::ModeNotAllowed),
            format!("{base}/mode"),
            "a node cannot be `disabled`: a device is disabled only through the mode state machine, with a reason and an expiry (#36), and a device removed from management belongs in the `unmanaged` group",
        ));
    }
    let mut not_allowed = |field: &str, why: &str| {
        errors.push(herr(
            HierarchyCode::FieldNotAllowed,
            format!("{base}/{field}"),
            why,
        ));
    };
    let kind = n.kind;
    if n.rank.is_some() && kind != NodeKind::DynamicGroup {
        not_allowed("rank", "only a dynamic group has a rank");
    }
    if n.precedence.is_some()
        && !matches!(kind, NodeKind::Global | NodeKind::Tenant | NodeKind::Group)
    {
        not_allowed(
            "precedence",
            "the precedence model is chosen by the global node, a tenant or, if the tenant allows it, a group",
        );
    }
    if n.tenant_options.is_some() && !matches!(kind, NodeKind::Global | NodeKind::Tenant) {
        not_allowed(
            "tenant_options",
            "only the global node and tenants have tenant options",
        );
    }
    if n.builtin.is_some() && kind != NodeKind::Group {
        not_allowed("builtin", "only a group can be built in");
    }
    if n.allow_auto_assignment.is_some() && kind != NodeKind::Group {
        not_allowed(
            "allow_auto_assignment",
            "only a group takes part in placement",
        );
    }
    if n.builtin == Some(Builtin::Unmanaged) && has_config(n) {
        not_allowed(
            "builtin",
            "the `unmanaged` group is removed from management: it has no policies, settings or modes",
        );
    }
    for (key, len, max) in [
        ("assignments", n.assignments.len(), MAX_ASSIGNMENTS_PER_NODE),
        ("rule_sets", n.rule_sets.len(), MAX_REFS_PER_NODE),
        ("categories", n.categories.len(), MAX_REFS_PER_NODE),
        (
            "suppress_inherited",
            n.suppress_inherited.len(),
            MAX_SUPPRESSIONS_PER_NODE,
        ),
    ] {
        if len > max {
            errors.push(herr(
                HierarchyCode::TooMany,
                format!("{base}/{key}"),
                format!("{len} entries; at most {max} are allowed"),
            ));
        }
    }
    for (key, value) in &n.settings {
        if let Some(problem) = setting_problem(key, value) {
            errors.push(herr(
                HierarchyCode::InvalidSetting,
                format!("{base}/settings/{}", pointer_escape(key)),
                problem,
            ));
        }
    }
    let mut locked = BTreeSet::new();
    for (i, key) in n.locked_settings.iter().enumerate() {
        let path = format!("{base}/locked_settings/{i}");
        if !setting_keys().contains(key) && !MODE_OPTION_LOCKS.contains(&key.as_str()) {
            errors.push(herr(
                HierarchyCode::InvalidSetting,
                path,
                format!(
                    "`{key}` is not a policy setting or one of {}",
                    MODE_OPTION_LOCKS.join(", ")
                ),
            ));
        } else if !locked.insert(key) {
            errors.push(herr(
                HierarchyCode::InvalidSetting,
                path,
                format!("`{key}` is listed more than once"),
            ));
        }
    }
    let mut suppressed = BTreeSet::new();
    for (i, id) in n.suppress_inherited.iter().enumerate() {
        if !suppressed.insert(id) {
            errors.push(herr(
                HierarchyCode::SuppressUnknownRule,
                format!("{base}/suppress_inherited/{i}"),
                format!("rule {id} is listed more than once"),
            ));
        }
    }
    let mut categories = BTreeSet::new();
    for (i, c) in n.categories.iter().enumerate() {
        let path = format!("{base}/categories/{i}");
        if let Some(problem) = crate::validate::category_problem(c) {
            errors.push(herr(HierarchyCode::InvalidCategory, path, problem));
        } else if !categories.insert(c) {
            errors.push(herr(
                HierarchyCode::InvalidCategory,
                path,
                format!("category `{c}` is listed more than once"),
            ));
        }
    }
}

pub(crate) fn pointer_escape(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

fn check_node_refs(
    info: &NodeInfo,
    policies: &BTreeMap<PolicyId, PolicyInfo>,
    catalogue: &Catalogue,
    errors: &mut Vec<HierarchyError>,
) {
    let base = info.path();
    let (mut seen_policy, mut seen_slot) = (BTreeMap::new(), BTreeMap::new());
    for (i, a) in info.node.assignments.iter().enumerate() {
        let path = format!("{base}/assignments/{i}");
        match policies.get(&a.policy) {
            None => errors.push(herr(
                HierarchyCode::UnknownPolicy,
                format!("{path}/policy"),
                format!("policy {} does not exist", a.policy),
            )),
            Some(p) if !visible(p.realm, info) => errors.push(herr(
                HierarchyCode::NotVisible,
                format!("{path}/policy"),
                format!(
                    "policy `{}` belongs to another tenant",
                    p.document.policy.name
                ),
            )),
            Some(_) => {}
        }
        if let Some(first) = seen_policy.insert(a.policy, i) {
            errors.push(herr(
                HierarchyCode::DuplicateAssignment,
                format!("{path}/policy"),
                format!(
                    "policy {} is already assigned by {base}/assignments/{first}",
                    a.policy
                ),
            ));
        }
        if let Some(first) = seen_slot.insert(a.slot_order, i) {
            errors.push(herr(HierarchyCode::DuplicateAssignment, format!("{path}/slot_order"), format!("slot {} is already used by {base}/assignments/{first}; each slot on a node is unique", a.slot_order)));
        }
    }
    let mut seen_lib = BTreeMap::new();
    for (i, r) in info.node.rule_sets.iter().enumerate() {
        let path = format!("{base}/rule_sets/{i}");
        if let Some(first) = seen_lib.insert(r.id, i) {
            errors.push(herr(
                HierarchyCode::DuplicateAssignment,
                path.clone(),
                format!(
                    "library {} is already assigned by {base}/rule_sets/{first}",
                    r.id
                ),
            ));
        }
        match catalogue.resolve(r, info.visibility()) {
            Err(e) => errors.extend(lib_errors(&path, vec![e])),
            Ok(lib) if !matches!(lib.content, LibraryContent::RuleSet { .. }) => errors.push(herr(
                HierarchyCode::Library(LibraryCode::RefKindNotAllowed),
                path,
                format!(
                    "library `{}` is a `{}`; a node assigns rule set libraries only",
                    lib.name,
                    lib.content.kind()
                ),
            )),
            Ok(_) => {}
        }
    }
}

pub(crate) fn visible(realm: Realm, info: &NodeInfo) -> bool {
    match realm {
        Realm::Global => true,
        Realm::Tenant(t) => info.tenant == Some(t),
    }
}

fn check_policies(
    input: &[super::PolicyEntry],
    tenants: &BTreeSet<NodeId>,
    catalogue: &Catalogue,
    errors: &mut Vec<HierarchyError>,
) -> BTreeMap<PolicyId, PolicyInfo> {
    let mut out = BTreeMap::new();
    for (i, entry) in input.iter().enumerate() {
        let base = format!("/policies/{i}");
        let id = entry.document.policy.id;
        if let Some(first) = out.get(&id).map(|p: &PolicyInfo| p.index) {
            errors.push(herr(
                HierarchyCode::DuplicateId,
                format!("{base}/document/policy/id"),
                format!("policy ID {id} is already used by /policies/{first}"),
            ));
            continue;
        }
        if let Realm::Tenant(t) = entry.realm
            && !tenants.contains(&t)
        {
            errors.push(herr(
                HierarchyCode::UnknownNode,
                format!("{base}/realm"),
                format!("tenant {t} does not exist"),
            ));
        }
        let from = realm_vis(entry.realm);
        let mut document = entry.document.clone();
        let (mut used, mut refs, mut ok) = (BTreeSet::new(), BTreeSet::new(), true);
        for (j, set) in document.rule_sets.iter_mut().enumerate() {
            for (k, rule) in set.rules.iter_mut().enumerate() {
                for (_, r) in refs_in(&rule.match_) {
                    refs.insert(r.id);
                }
                match catalogue.expand(&rule.match_, from, &mut used) {
                    Ok(tree) => rule.match_ = tree,
                    Err(e) => {
                        ok = false;
                        errors.extend(lib_errors(
                            &format!("{base}/document/rule_sets/{j}/rules/{k}/match"),
                            vec![e],
                        ));
                    }
                }
            }
        }
        if !scope_refs(
            &mut document,
            |p| format!("{base}/document{p}"),
            catalogue,
            from,
            &mut used,
            &mut refs,
            errors,
        ) || !ok
        {
            continue;
        }
        match document.validate() {
            Ok(v) => {
                out.insert(
                    id,
                    PolicyInfo {
                        index: i,
                        realm: entry.realm,
                        document: v.into_document(),
                        used,
                        refs,
                    },
                );
            }
            Err(findings) => {
                for f in findings
                    .into_iter()
                    .filter(|f| f.severity == Severity::Error)
                {
                    errors.push(herr(
                        HierarchyCode::Policy(f.code),
                        format!("{base}/document{}", f.path),
                        f.message,
                    ));
                }
            }
        }
    }
    out
}

fn check_rule_set_libraries(
    libraries: &[Library],
    catalogue: &Catalogue,
    errors: &mut Vec<HierarchyError>,
) -> BTreeMap<Version, RuleSetInfo> {
    let mut out = BTreeMap::new();
    for (i, lib) in libraries.iter().enumerate() {
        let LibraryContent::RuleSet { rule_set } = &lib.content else {
            continue;
        };
        if out.contains_key(&(lib.id, lib.version)) {
            continue;
        }
        let base = format!("/libraries/{i}/content/rule_set");
        let from = realm_vis(lib.realm);
        let mut set = rule_set.clone();
        let (mut used, mut ok) = (BTreeSet::new(), true);
        for (k, rule) in set.rules.iter_mut().enumerate() {
            match catalogue.expand(&rule.match_, from, &mut used) {
                Ok(tree) => rule.match_ = tree,
                Err(e) => {
                    ok = false;
                    errors.extend(lib_errors(&format!("{base}/rules/{k}/match"), vec![e]));
                }
            }
        }
        if !ok {
            continue;
        }
        let mut wrapped = wrap(set);
        let mut refs = BTreeSet::new();
        if !scope_refs(
            &mut wrapped,
            |p| format!("{base}{}", p.strip_prefix("/rule_sets/0").unwrap_or(p)),
            catalogue,
            from,
            &mut used,
            &mut refs,
            errors,
        ) {
            continue;
        }
        let Some(mut set) = wrapped.rule_sets.pop() else {
            continue;
        };
        set.band = 0;
        match wrap(set).validate() {
            Ok(v) => {
                if let Some(set) = v.into_document().rule_sets.pop() {
                    out.insert(
                        (lib.id, lib.version),
                        RuleSetInfo {
                            rule_set: set,
                            used,
                        },
                    );
                }
            }
            Err(findings) => {
                for f in findings
                    .into_iter()
                    .filter(|f| f.severity == Severity::Error)
                {
                    let rest = f.path.strip_prefix("/rule_sets/0").unwrap_or_default();
                    errors.push(herr(
                        HierarchyCode::Library(LibraryCode::InvalidRuleSet),
                        format!("{base}{rest}"),
                        format!("{}: {}", f.code, f.message),
                    ));
                }
            }
        }
    }
    out
}

fn scope_refs(
    doc: &mut PolicyDocument,
    map_path: impl Fn(&str) -> String,
    catalogue: &Catalogue,
    from: Visibility,
    used: &mut BTreeSet<Version>,
    refs: &mut BTreeSet<LibraryId>,
    errors: &mut Vec<HierarchyError>,
) -> bool {
    let mut ok = true;
    for (path, r, kind) in crate::scope::document_set_refs(doc) {
        match catalogue.resolve(&r, from) {
            Err(e) => {
                ok = false;
                errors.push(herr(
                    HierarchyCode::Library(e.code),
                    map_path(&path),
                    e.message,
                ));
            }
            Ok(lib) if lib.content.kind() != kind => {
                ok = false;
                errors.push(herr(
                    HierarchyCode::Library(LibraryCode::RefKindNotAllowed),
                    map_path(&path),
                    format!(
                        "library `{}` is a `{}`; this position needs a `{}`",
                        lib.name,
                        lib.content.kind(),
                        kind.as_str()
                    ),
                ));
            }
            Ok(_) => {}
        }
    }
    if !ok {
        return false;
    }
    crate::scope::for_each_document_set_ref(doc, |r| {
        if let Ok(lib) = catalogue.resolve(r, from) {
            used.insert((lib.id, lib.version));
            refs.insert(lib.id);
            r.pin = Pin::Version(lib.version);
        }
    });
    true
}

fn wrap(set: RuleSet) -> PolicyDocument {
    PolicyDocument {
        schema_version: schema::CURRENT,
        policy: Policy {
            id: PolicyId(set.id.0),
            name: "Library".to_owned(),
            description: None,
            revision: 0,
            precedence_model: PrecedenceModel::DenyWins,
            precedence_options: PrecedenceOptions::default(),
            mode: Mode::Enforce,
            mode_options: ModeOptions::default(),
            settings: PolicySettings::default(),
            unknown: UnknownPolicy::default(),
            governance: GovernanceSettings::default(),
            perf: PerfSettings::default(),
            exclusions: PerfExclusions::default(),
            rule_sets: vec![set.id],
            scope: None,
            rule_set_scopes: Vec::new(),
            location_profiles: Vec::new(),
            confirm_permit_all: None,
            metadata: Metadata::default(),
        },
        rule_sets: vec![set],
    }
}

impl ValidatedHierarchy {
    /// The node, if it exists.
    #[must_use]
    pub fn node(&self, id: NodeId) -> Option<&Node> {
        self.nodes.get(&id).map(|n| &n.node)
    }
    /// The revision of the snapshot.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }
    /// The libraries.
    #[must_use]
    pub const fn catalogue(&self) -> &Catalogue {
        &self.catalogue
    }

    fn tenant_opt<T>(
        &self,
        tenant: Option<NodeId>,
        f: impl Fn(TenantOptions) -> Option<T>,
    ) -> Option<T> {
        let get = |id: Option<NodeId>| {
            id.and_then(|i| self.nodes.get(&i))?
                .node
                .tenant_options
                .and_then(&f)
        };
        get(tenant).or_else(|| get(self.global))
    }

    pub(crate) fn options(&self, tenant: Option<NodeId>) -> (LevelOrder, ModeMerge) {
        (
            self.tenant_opt(tenant, |o| o.level_order)
                .unwrap_or_default(),
            self.tenant_opt(tenant, |o| o.mode_merge)
                .unwrap_or_default(),
        )
    }

    pub(crate) fn place_on_user_change(&self, tenant: NodeId) -> bool {
        self.tenant_opt(Some(tenant), |o| o.place_on_user_change)
            .unwrap_or(false)
    }

    /// Checks that library `id` can be deleted (nothing references it).
    pub fn check_delete(&self, id: LibraryId) -> Result<(), HierarchyError> {
        let mut users = BTreeSet::new();
        for info in self.nodes.values() {
            if info.node.rule_sets.iter().any(|r: &LibraryRef| r.id == id) {
                users.insert(format!("node `{}` ({})", info.node.name, info.path()));
            }
            for c in &info.node.categories {
                if self
                    .catalogue
                    .in_category(c, info.visibility())
                    .iter()
                    .any(|l| l.id == id)
                {
                    users.insert(format!(
                        "node `{}` through category `{c}` ({})",
                        info.node.name,
                        info.path()
                    ));
                }
            }
        }
        for p in self.policies.values() {
            if p.refs.contains(&id) {
                users.insert(format!(
                    "policy `{}` (/policies/{})",
                    p.document.policy.name, p.index
                ));
            }
        }
        for ((lib_id, version), lib) in self.catalogue.versions() {
            if lib_id == id {
                continue;
            }
            let in_scope = match &lib.content {
                LibraryContent::RuleSet { rule_set } => crate::scope::rule_set_scopes(rule_set)
                    .iter()
                    .any(|(_, s)| crate::scope::set_refs(s).iter().any(|(_, r, _)| r.id == id)),
                _ => false,
            };
            if in_scope
                || lib
                    .content
                    .trees()
                    .iter()
                    .any(|(_, t)| refs_in(t).iter().any(|(_, r)| r.id == id))
            {
                let at = self
                    .library_index
                    .get(&(lib_id, version))
                    .copied()
                    .unwrap_or(0);
                users.insert(format!(
                    "library `{}` v{version} (/libraries/{at})",
                    lib.name
                ));
            }
        }
        if users.is_empty() {
            Ok(())
        } else {
            let at = self
                .catalogue
                .versions()
                .find(|((l, _), _)| *l == id)
                .and_then(|(v, _)| self.library_index.get(&v))
                .map_or_else(|| "/libraries".to_owned(), |i| format!("/libraries/{i}"));
            Err(herr(
                HierarchyCode::InUse,
                at,
                format!(
                    "library {id} is still used by {}",
                    users.into_iter().collect::<Vec<_>>().join(", ")
                ),
            ))
        }
    }

    /// Creates a new unlinked node copied once from `template`.
    pub fn copy_from_template(
        &self,
        template: NodeId,
        id: NodeId,
        name: String,
        kind: NodeKind,
        parent: NodeId,
    ) -> Result<Node, HierarchyError> {
        let t = &self
            .nodes
            .get(&template)
            .filter(|t| t.node.kind == NodeKind::Template)
            .ok_or_else(|| {
                herr(
                    HierarchyCode::InvalidTemplate,
                    "",
                    format!("node {template} is not a template"),
                )
            })?
            .node;
        Ok(Node {
            id,
            name,
            kind,
            parent: Some(parent),
            builtin: None,
            template: None,
            assignments: t.assignments.clone(),
            rule_sets: t.rule_sets.clone(),
            categories: t.categories.clone(),
            suppress_inherited: t.suppress_inherited.clone(),
            settings: t.settings.clone(),
            locked_settings: t.locked_settings.clone(),
            mode: t.mode,
            lock_mode: t.lock_mode,
            precedence: None,
            tenant_options: None,
            rank: None,
            allow_auto_assignment: None,
        })
    }
}
