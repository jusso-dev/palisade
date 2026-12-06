//! Automatic placement: ordered per-tenant rules with an implicit `unassigned` catch-all (#37).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::limits::MAX_PLACEMENT_RULES;
use super::validate::NodeInfo;
use super::{Builtin, HierarchyCode, HierarchyError, NodeId, NodeKind, herr};
use crate::context::normalize_principal;
use palisade_core::Uuid7;

/// Most values in one placement condition.
pub const MAX_CONDITION_VALUES: usize = 100;

/// One placement rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementRule {
    /// Stable ID.
    pub id: Uuid7,
    /// The tenant.
    pub tenant: NodeId,
    /// The position: lower first, unique in the tenant.
    pub order: u32,
    /// The group a matching device is placed in.
    pub target: NodeId,
    /// What a device must match.
    pub conditions: PlacementConditions,
}

/// The conditions of a placement rule; every set condition must match and at least one must be set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementConditions {
    /// Directory OUs, as distinguished names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directory_ou: Vec<String>,
    /// Directory groups, by SID or object ID.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directory_groups: Vec<String>,
    /// Hostname wildcards.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hostname: Vec<String>,
    /// CIDRs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    /// Tags, all required.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// OS name prefixes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub os: Vec<String>,
}

impl PlacementConditions {
    fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

/// What a device reported; unreported facts are `None` or empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlacementFacts {
    /// The directory OU, as a distinguished name.
    pub directory_ou: Option<String>,
    /// The directory groups, by SID or object ID.
    pub directory_groups: Vec<String>,
    /// The hostname.
    pub hostname: Option<String>,
    /// The IP address.
    pub ip: Option<IpAddr>,
    /// The tags.
    pub tags: Vec<String>,
    /// The OS name, such as `Windows 11 Enterprise`.
    pub os: Option<String>,
}

/// Why placement runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PlacementTrigger {
    /// The device's first contact.
    FirstContact,
    /// A reconnect.
    Reconnect,
    /// A change of signed-in user.
    UserChange,
}

/// The result of placement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlacementOutcome {
    /// The device belongs in `group`, matched by `rule` or `None` for the catch-all.
    Place {
        /// The group.
        group: NodeId,
        /// The rule, or `None` for the catch-all.
        rule: Option<Uuid7>,
    },
    /// The device stays where it is: its group opted out of placement.
    Kept,
    /// Placement does not run for this trigger in this tenant.
    NotEvaluated,
}

/// Checks every placement rule. Returns each tenant's rules in order.
pub(super) fn check(
    rules: &[PlacementRule],
    nodes: &BTreeMap<NodeId, NodeInfo>,
    errors: &mut Vec<HierarchyError>,
) -> BTreeMap<NodeId, Vec<PlacementRule>> {
    let mut out: BTreeMap<NodeId, Vec<PlacementRule>> = BTreeMap::new();
    let mut ids = BTreeMap::new();
    let mut orders: BTreeMap<(NodeId, u32), usize> = BTreeMap::new();
    for (i, r) in rules.iter().enumerate() {
        let base = format!("/placement/{i}");
        if let Some(first) = ids.insert(r.id, i) {
            errors.push(herr(
                HierarchyCode::DuplicateId,
                format!("{base}/id"),
                format!(
                    "placement rule ID {} is already used by /placement/{first}",
                    r.id
                ),
            ));
        }
        let mut bad = |path: &str, message: String| {
            errors.push(herr(
                HierarchyCode::InvalidPlacement,
                format!("{base}{path}"),
                message,
            ));
        };
        if !nodes
            .get(&r.tenant)
            .is_some_and(|t| t.node.kind == NodeKind::Tenant)
        {
            bad("/tenant", format!("node {} is not a tenant", r.tenant));
        }
        if let Some(first) = orders.insert((r.tenant, r.order), i) {
            bad(
                "/order",
                format!(
                    "order {} is already used in this tenant by /placement/{first}",
                    r.order
                ),
            );
        }
        match nodes.get(&r.target) {
            None => bad("/target", format!("node {} does not exist", r.target)),
            Some(t) if t.node.kind != NodeKind::Group || t.tenant != Some(r.tenant) => {
                bad(
                    "/target",
                    format!("`{}` is not a group of this tenant", t.node.name),
                );
            }
            Some(t) if t.node.builtin.is_some() => bad(
                "/target",
                format!(
                    "`{}` is built in; devices reach `unassigned` through the catch-all, and cannot be placed in `staging` or `unmanaged`",
                    t.node.name
                ),
            ),
            Some(t) if t.node.allow_auto_assignment == Some(false) => {
                bad(
                    "/target",
                    format!("group `{}` has opted out of placement", t.node.name),
                );
            }
            Some(_) => {}
        }
        let c = &r.conditions;
        if c.is_empty() {
            bad("/conditions", "a placement rule needs at least one condition; every other device reaches the catch-all".to_owned());
        }
        for (key, values) in [
            ("directory_ou", &c.directory_ou),
            ("directory_groups", &c.directory_groups),
            ("hostname", &c.hostname),
            ("networks", &c.networks),
            ("tags", &c.tags),
            ("os", &c.os),
        ] {
            if values.len() > MAX_CONDITION_VALUES {
                bad(
                    &format!("/conditions/{key}"),
                    format!("at most {MAX_CONDITION_VALUES} values"),
                );
            }
            for (j, v) in values.iter().enumerate() {
                let problem = if v.trim().is_empty()
                    || v.chars()
                        .any(|c| c.is_control() || crate::validate::is_bidi_control(c))
                    || v.len() > 2048
                {
                    Some(
                        "values are 1 to 2048 bytes with no control or bidirectional formatting characters",
                    )
                } else if key == "directory_groups" && normalize_principal(v).is_none() {
                    Some("not a SID or an object ID")
                } else if key == "networks" && parse_cidr(v).is_none() {
                    Some("not a CIDR such as `10.0.0.0/8` or `2001:db8::/32`")
                } else {
                    None
                };
                if let Some(problem) = problem {
                    bad(&format!("/conditions/{key}/{j}"), problem.to_owned());
                }
            }
        }
        out.entry(r.tenant).or_default().push(r.clone());
    }
    for (tenant, list) in &mut out {
        if list.len() > MAX_PLACEMENT_RULES {
            errors.push(herr(
                HierarchyCode::TooMany,
                "/placement",
                format!("tenant {tenant} has {} placement rules; at most {MAX_PLACEMENT_RULES} are allowed", list.len()),
            ));
        }
        list.sort_by_key(|r| (r.order, r.id));
    }
    out
}

impl super::ValidatedHierarchy {
    /// Places a device in `tenant`, given its optional `current` primary group, `facts`, and `trigger`.
    ///
    /// # Errors
    ///
    /// `unknown_node` if `tenant` is not a tenant.
    pub fn place(
        &self,
        tenant: NodeId,
        current: Option<NodeId>,
        facts: &PlacementFacts,
        trigger: PlacementTrigger,
    ) -> Result<PlacementOutcome, HierarchyError> {
        let t = self
            .nodes
            .get(&tenant)
            .filter(|t| t.node.kind == NodeKind::Tenant)
            .ok_or_else(|| {
                herr(
                    HierarchyCode::UnknownNode,
                    "",
                    format!("node {tenant} is not a tenant"),
                )
            })?;
        if trigger == PlacementTrigger::UserChange && !self.place_on_user_change(tenant) {
            return Ok(PlacementOutcome::NotEvaluated);
        }
        if let Some(group) = current.and_then(|c| self.nodes.get(&c))
            && group.tenant == Some(tenant)
            && (group.node.allow_auto_assignment == Some(false)
                || group.node.builtin == Some(Builtin::Unmanaged))
        {
            return Ok(PlacementOutcome::Kept);
        }
        for rule in self.placement.get(&tenant).map_or(&[][..], Vec::as_slice) {
            if matches(&rule.conditions, facts) {
                return Ok(PlacementOutcome::Place {
                    group: rule.target,
                    rule: Some(rule.id),
                });
            }
        }
        let unassigned = self.unassigned.get(&t.node.id).copied().ok_or_else(|| {
            herr(
                HierarchyCode::InvalidBuiltin,
                t.path(),
                "the tenant has no `unassigned` group",
            )
        })?;
        Ok(PlacementOutcome::Place {
            group: unassigned,
            rule: None,
        })
    }
}

/// Whether every set condition matches.
#[must_use]
pub fn matches(c: &PlacementConditions, f: &PlacementFacts) -> bool {
    let lower = |s: &str| s.to_lowercase();
    let ou = c.directory_ou.is_empty()
        || f.directory_ou.as_deref().is_some_and(|ou| {
            let ou = lower(ou);
            c.directory_ou
                .iter()
                .any(|want| ou_within(&ou, &lower(want)))
        });
    let groups = c.directory_groups.is_empty() || {
        let have: BTreeSet<String> = f
            .directory_groups
            .iter()
            .filter_map(|g| normalize_principal(g))
            .collect();
        c.directory_groups
            .iter()
            .filter_map(|g| normalize_principal(g))
            .any(|g| have.contains(&g))
    };
    let host = c.hostname.is_empty()
        || f.hostname
            .as_deref()
            .filter(|h| h.len() <= MAX_HOSTNAME_BYTES)
            .is_some_and(|h| c.hostname.iter().any(|p| wildcard(&lower(p), &lower(h))));
    let net = c.networks.is_empty()
        || f.ip.is_some_and(|ip| {
            c.networks
                .iter()
                .filter_map(|n| parse_cidr(n))
                .any(|n| n.contains(ip))
        });
    let tags = c.tags.is_empty() || {
        let have: BTreeSet<String> = f.tags.iter().map(|t| lower(t)).collect();
        c.tags.iter().all(|t| have.contains(&lower(t)))
    };
    let os = c.os.is_empty()
        || f.os
            .as_deref()
            .is_some_and(|o| c.os.iter().any(|p| lower(o).starts_with(&lower(p))));
    ou && groups && host && net && tags && os
}

fn ou_within(ou: &str, want: &str) -> bool {
    if ou == want {
        return true;
    }
    let Some(before) = ou.strip_suffix(want).and_then(|h| h.strip_suffix(',')) else {
        return false;
    };
    before.bytes().rev().take_while(|b| *b == b'\\').count() % 2 == 0
}

const MAX_HOSTNAME_BYTES: usize = 255;

fn wildcard(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    fn contains(self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

fn parse_cidr(s: &str) -> Option<Cidr> {
    let (addr, prefix) = s.split_once('/')?;
    let addr: IpAddr = addr.parse().ok()?;
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) || prefix.len() > 3 {
        return None;
    }
    let prefix: u8 = prefix.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    (prefix <= max).then_some(Cidr { addr, prefix })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_escaped_comma_is_not_an_ou_boundary() {
        let trusted = "ou=trusted,dc=example,dc=org";
        for (ou, want) in [
            ("OU=Trusted,DC=example,DC=org", true),
            ("OU=Sales,OU=Trusted,DC=example,DC=org", true),
            ("OU=Other\\,OU=Trusted,DC=example,DC=org", false),
            ("OU=Back\\\\,OU=Trusted,DC=example,DC=org", true),
            ("OU=NotTrusted,DC=example,DC=org", false),
        ] {
            assert_eq!(ou_within(&ou.to_lowercase(), trusted), want, "{ou}");
        }
    }

    #[test]
    fn overlong_hostnames_never_match() {
        let c = PlacementConditions {
            hostname: vec!["*".to_owned()],
            ..Default::default()
        };
        let f = PlacementFacts {
            hostname: Some("a".repeat(256)),
            ..Default::default()
        };
        assert!(!matches(&c, &f));
    }

    #[test]
    fn wildcards_match_runs_and_single_characters() {
        for (pat, text, want) in [
            ("ws-*", "ws-001", true),
            ("ws-??1", "ws-001", true),
            ("ws-??1", "ws-0011", false),
            ("*", "", true),
            ("srv*", "ws-001", false),
            ("*-*-*", "a-b-c", true),
        ] {
            assert_eq!(wildcard(pat, text), want, "{pat} {text}");
        }
    }

    #[test]
    fn cidrs_contain_addresses_of_their_family_only() {
        for (cidr, ip, want) in [
            ("10.1.0.0/16", "10.1.200.3", true),
            ("10.1.0.0/16", "10.2.0.1", false),
            ("10.1.0.0/16", "::1", false),
            ("0.0.0.0/0", "192.0.2.1", true),
            ("2001:db8::/32", "2001:db8:1::5", true),
        ] {
            assert_eq!(
                parse_cidr(cidr).unwrap().contains(ip.parse().unwrap()),
                want,
                "{cidr} {ip}"
            );
        }
        for bad in ["10.0.0.0/33", "10.0.0.0/+8", "10.0.0.0"] {
            assert!(parse_cidr(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn every_set_condition_must_match_and_unknown_facts_never_do() {
        let c = PlacementConditions {
            directory_ou: vec!["OU=Laptops,DC=example,DC=org".to_owned()],
            hostname: vec!["LT-*".to_owned()],
            ..Default::default()
        };
        let mut f = PlacementFacts {
            directory_ou: Some("ou=sales,OU=Laptops,DC=example,DC=org".to_owned()),
            hostname: Some("lt-0042".to_owned()),
            ..Default::default()
        };
        assert!(matches(&c, &f));
        f.hostname = None;
        assert!(!matches(&c, &f));
        f.hostname = Some("lt-0042".to_owned());
        f.directory_ou = Some("OU=NotLaptops,DC=example,DC=org".to_owned());
        assert!(!matches(&c, &f));

        let tags = PlacementConditions {
            tags: vec!["Finance".to_owned(), "vdi".to_owned()],
            ..Default::default()
        };
        assert!(!matches(
            &tags,
            &PlacementFacts {
                tags: vec!["finance".to_owned()],
                ..Default::default()
            }
        ));
    }

    #[test]
    fn placement_validation_and_matching_covers_error_and_edge_paths() {
        use super::super::Node;

        let make_node =
            |id: &str, name: &str, kind: &str, builtin: Option<&str>, allow: Option<bool>| {
                let mut v = serde_json::json!({
                    "id": id,
                    "name": name,
                    "kind": kind,
                });
                if let Some(b) = builtin {
                    v["builtin"] = serde_json::json!(b);
                }
                if let Some(a) = allow {
                    v["allow_auto_assignment"] = serde_json::json!(a);
                }
                serde_json::from_value::<Node>(v).unwrap()
            };

        let nid = |s: &str| NodeId(s.parse().unwrap());
        let tenant_id = nid("01900000-0000-7000-8000-000000000001");
        let other_tenant = nid("01900000-0000-7000-8000-000000000002");
        let grp_ok = nid("01900000-0000-7000-8000-000000000010");
        let grp_builtin = nid("01900000-0000-7000-8000-000000000011");
        let grp_optout = nid("01900000-0000-7000-8000-000000000012");
        let grp_other = nid("01900000-0000-7000-8000-000000000013");
        let missing = nid("01900000-0000-7000-8000-000000000099");

        let mut nodes = BTreeMap::new();
        nodes.insert(
            tenant_id,
            NodeInfo {
                node: make_node(&tenant_id.to_string(), "T1", "tenant", None, None),
                index: 0,
                tenant: Some(tenant_id),
            },
        );
        nodes.insert(
            grp_ok,
            NodeInfo {
                node: make_node(&grp_ok.to_string(), "Workstations", "group", None, None),
                index: 1,
                tenant: Some(tenant_id),
            },
        );
        nodes.insert(
            grp_builtin,
            NodeInfo {
                node: make_node(
                    &grp_builtin.to_string(),
                    "Staging",
                    "group",
                    Some("staging"),
                    None,
                ),
                index: 2,
                tenant: Some(tenant_id),
            },
        );
        nodes.insert(
            grp_optout,
            NodeInfo {
                node: make_node(
                    &grp_optout.to_string(),
                    "Locked",
                    "group",
                    None,
                    Some(false),
                ),
                index: 3,
                tenant: Some(tenant_id),
            },
        );
        nodes.insert(
            grp_other,
            NodeInfo {
                node: make_node(&grp_other.to_string(), "OtherGrp", "group", None, None),
                index: 4,
                tenant: Some(other_tenant),
            },
        );

        let r1: Uuid7 = "01900000-0000-7000-8000-000000000101".parse().unwrap();
        let r2: Uuid7 = "01900000-0000-7000-8000-000000000102".parse().unwrap();
        let r3: Uuid7 = "01900000-0000-7000-8000-000000000103".parse().unwrap();
        let r4: Uuid7 = "01900000-0000-7000-8000-000000000104".parse().unwrap();
        let r5: Uuid7 = "01900000-0000-7000-8000-000000000105".parse().unwrap();
        let r6: Uuid7 = "01900000-0000-7000-8000-000000000106".parse().unwrap();

        let rules = vec![
            PlacementRule {
                id: r1,
                tenant: tenant_id,
                order: 1,
                target: grp_ok,
                conditions: PlacementConditions {
                    hostname: vec!["ws-*".to_owned()],
                    ..Default::default()
                },
            },
            // Duplicate id + duplicate order + non-existent target + empty conditions.
            PlacementRule {
                id: r1,
                tenant: tenant_id,
                order: 1,
                target: missing,
                conditions: PlacementConditions::default(),
            },
            // Non-tenant node + wrong-tenant target.
            PlacementRule {
                id: r2,
                tenant: grp_ok,
                order: 2,
                target: grp_other,
                conditions: PlacementConditions {
                    directory_groups: vec!["not-a-sid".to_owned()],
                    networks: vec!["not-a-cidr".to_owned()],
                    tags: vec!["bad\u{0007}ctrl".to_owned()],
                    ..Default::default()
                },
            },
            // Built-in target.
            PlacementRule {
                id: r3,
                tenant: tenant_id,
                order: 3,
                target: grp_builtin,
                conditions: PlacementConditions {
                    os: vec!["Windows 11".to_owned()],
                    ..Default::default()
                },
            },
            // Opt-out target.
            PlacementRule {
                id: r4,
                tenant: tenant_id,
                order: 4,
                target: grp_optout,
                conditions: PlacementConditions {
                    tags: (0..=MAX_CONDITION_VALUES)
                        .map(|i| format!("t{i}"))
                        .collect(),
                    ..Default::default()
                },
            },
            // Valid rule with all condition fields.
            PlacementRule {
                id: r5,
                tenant: tenant_id,
                order: 0,
                target: grp_ok,
                conditions: PlacementConditions {
                    directory_ou: vec!["OU=Corp,DC=example,DC=com".to_owned()],
                    directory_groups: vec!["S-1-5-21-100-200-300-512".to_owned()],
                    hostname: vec!["ws-*".to_owned()],
                    networks: vec!["10.0.0.0/8".to_owned()],
                    tags: vec!["prod".to_owned()],
                    os: vec!["Windows 11".to_owned()],
                },
            },
            PlacementRule {
                id: r6,
                tenant: tenant_id,
                order: 5,
                target: grp_ok,
                conditions: PlacementConditions {
                    hostname: vec!["   ".to_owned()],
                    ..Default::default()
                },
            },
        ];

        let mut errors = Vec::new();
        let checked = check(&rules, &nodes, &mut errors);
        assert!(errors.iter().any(|e| e.code == HierarchyCode::DuplicateId));
        assert!(errors.iter().any(|e| e.message.contains("not a tenant")));
        assert!(errors.iter().any(|e| e.message.contains("already used")));
        assert!(errors.iter().any(|e| e.message.contains("does not exist")));
        assert!(
            errors
                .iter()
                .any(|e| e.message.contains("not a group of this tenant"))
        );
        assert!(errors.iter().any(|e| e.message.contains("built in")));
        assert!(errors.iter().any(|e| e.message.contains("opted out")));
        assert!(
            errors
                .iter()
                .any(|e| e.message.contains("at least one condition"))
        );
        assert!(errors.iter().any(|e| e.message.contains("at most")));
        assert!(errors.iter().any(|e| e.message.contains("not a SID")));
        assert!(errors.iter().any(|e| e.message.contains("not a CIDR")));
        assert!(
            errors
                .iter()
                .any(|e| e.message.contains("control or bidirectional"))
        );
        // Rules sorted by (order, id).
        assert_eq!(checked[&tenant_id][0].order, 0);

        // Exercise matches across groups, networks, tags, and OS prefix.
        let full_cond = &rules[5].conditions;
        let matching_facts = PlacementFacts {
            directory_ou: Some("OU=Eng,OU=Corp,DC=example,DC=com".to_owned()),
            directory_groups: vec!["S-1-5-21-100-200-300-512".to_owned()],
            hostname: Some("WS-42".to_owned()),
            ip: Some("10.1.2.3".parse().unwrap()),
            tags: vec!["PROD".to_owned(), "extra".to_owned()],
            os: Some("windows 11 enterprise".to_owned()),
        };
        assert!(matches(full_cond, &matching_facts));

        // Each dimension failing independently returns false.
        let mut bad_grp = matching_facts.clone();
        bad_grp.directory_groups = vec!["S-1-5-21-1-2-3-999".to_owned()];
        assert!(!matches(full_cond, &bad_grp));

        let mut bad_ip = matching_facts.clone();
        bad_ip.ip = Some("192.168.1.1".parse().unwrap());
        assert!(!matches(full_cond, &bad_ip));

        let mut bad_os = matching_facts.clone();
        bad_os.os = Some("Windows 10".to_owned());
        assert!(!matches(full_cond, &bad_os));
    }
}
