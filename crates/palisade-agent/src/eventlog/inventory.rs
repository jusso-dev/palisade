//! The per-device table of active OS-native policies (#58).
//!
//! Each policy activation event (3099) names a policy (its ID, name, GUID
//! and hash) and its option bits. The table keeps the latest activation of
//! each policy for event processing and native verification. The live
//! journal persists per-owner activation evidence. The health probe joins
//! it to policy GUIDs currently reported by the OS.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use palisade_core::codeintegrity::PolicyOptions;
use palisade_proto::events::{Guid, Timestamp};
use palisade_proto::mapping::Record;

/// The policy activation event ID.
pub const POLICY_ACTIVATED: u32 = 3099;

/// The most policies the table keeps. The OS allows far fewer active at
/// once; the cap bounds memory against a forged flood.
pub const MAX_POLICIES: usize = 256;

/// One active policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivePolicy {
    /// The policy's ID string, or its GUID where no ID is given.
    pub id: String,
    /// The policy's name.
    pub name: Option<String>,
    /// The policy's GUID.
    pub guid: Option<String>,
    /// The policy's hash, as hex.
    pub hash: Option<String>,
    /// The option bits, if they could be read.
    pub options: Option<PolicyOptions>,
    /// When it was activated.
    pub activated: Timestamp,
}

impl ActivePolicy {
    /// The names of its set option bits.
    #[must_use]
    pub fn option_names(&self) -> Vec<&'static str> {
        self.options
            .map(|o| o.names().collect())
            .unwrap_or_default()
    }

    /// Whether it is in audit mode. `None` when the options are unknown.
    #[must_use]
    pub fn is_audit(&self) -> Option<bool> {
        self.options.map(PolicyOptions::is_audit)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PolicyKey {
    Guid(Guid),
    Legacy(String),
}

/// The table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyInventory {
    policies: BTreeMap<PolicyKey, ActivePolicy>,
    refused: u64,
}

fn field<'a>(r: &'a Record, names: &[&str]) -> Option<&'a str> {
    names
        .iter()
        .filter_map(|n| r.fields.get(*n))
        .map(|v| v.trim())
        .find(|v| !v.is_empty() && *v != "-")
}

/// Reads an options value: decimal, or hex with `0x`.
pub(super) fn options(text: &str) -> Option<PolicyOptions> {
    let n = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
        None => text.parse().ok()?,
    };
    Some(PolicyOptions(n))
}

impl PolicyInventory {
    /// Records `record` if it is a policy activation. Returns whether the
    /// table changed.
    pub fn observe(&mut self, record: &Record) -> bool {
        if record.event_id != POLICY_ACTIVATED {
            return false;
        }
        let guid = field(record, &["PolicyGUID"]).map(str::to_owned);
        let Some(id) = field(record, &["PolicyIdBuffer", "PolicyID"])
            .map(str::to_owned)
            .or_else(|| guid.clone())
        else {
            self.refused = self.refused.saturating_add(1);
            return false;
        };
        // PolicyIdBuffer can be a version string shared by unrelated policies.
        let key = guid
            .as_deref()
            .and_then(|raw| {
                raw.trim_matches(['{', '}'])
                    .to_ascii_lowercase()
                    .parse::<Guid>()
                    .ok()
            })
            .map_or_else(|| PolicyKey::Legacy(id.clone()), PolicyKey::Guid);
        if !self.policies.contains_key(&key) && self.policies.len() >= MAX_POLICIES {
            self.refused = self.refused.saturating_add(1);
            return false;
        }
        let policy = ActivePolicy {
            id,
            name: field(record, &["PolicyNameBuffer", "PolicyName"]).map(str::to_owned),
            guid,
            hash: field(record, &["PolicyHash"]).map(str::to_owned),
            options: field(record, &["Options"]).and_then(options),
            activated: record.time_created,
        };
        // An older activation delivered late does not replace a newer one.
        if self
            .policies
            .get(&key)
            .is_some_and(|p| p.activated > policy.activated || p == &policy)
        {
            return false;
        }
        self.policies.insert(key, policy);
        true
    }

    /// The active policies, by ID.
    pub fn policies(&self) -> impl Iterator<Item = &ActivePolicy> {
        self.policies.values()
    }

    /// How many activations could not be recorded (no ID, or the table was
    /// full).
    #[must_use]
    pub const fn refused(&self) -> u64 {
        self.refused
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(id: u32, at: i64, fields: &[(&str, &str)]) -> Record {
        Record {
            event_id: id,
            time_created: Timestamp::from_unix_micros(at).unwrap(),
            record_id: None,
            channel: None,
            activity_id: None,
            fields: fields
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    #[test]
    fn activations_are_kept_by_policy() {
        let mut inv = PolicyInventory::default();
        assert!(!inv.observe(&rec(3076, 0, &[])));
        let a = rec(
            3099,
            10,
            &[
                ("PolicyIdBuffer", "Base"),
                ("PolicyNameBuffer", "Base policy"),
                ("PolicyGUID", "{a244370e-44c9-4c06-b551-f6016e563076}"),
                ("PolicyHash", "AB"),
                ("Options", "0x00010004"),
            ],
        );
        assert!(inv.observe(&a));
        let p = inv.policies().next().unwrap();
        assert_eq!(p.option_names(), ["UMCI", "Audit"]);
        assert_eq!(p.is_audit(), Some(true));
        assert_eq!(p.name.as_deref(), Some("Base policy"));
        // A later activation replaces it; an older one does not.
        assert!(!inv.observe(&a), "a replay does not change the table");
        let newer = rec(
            3099,
            20,
            &[
                ("PolicyIdBuffer", "Revised"),
                ("PolicyGUID", "{A244370E-44C9-4C06-B551-F6016E563076}"),
                ("Options", "4"),
            ],
        );
        assert!(inv.observe(&newer));
        assert_eq!(inv.policies().count(), 1);
        assert_eq!(inv.policies().next().unwrap().is_audit(), Some(false));
        let companion = rec(
            3099,
            20,
            &[
                ("PolicyIdBuffer", "Revised"),
                ("PolicyGUID", "{A244370E-44C9-4C06-B551-F6016E563077}"),
                ("Options", "65540"),
            ],
        );
        assert!(inv.observe(&companion));
        assert_eq!(inv.policies().count(), 2);
        assert!(!inv.observe(&a));
        // An unreadable options value is unknown, not zero.
        inv.observe(&rec(3099, 30, &[("PolicyGUID", "{g}"), ("Options", "zz")]));
        let g = inv.policies().find(|p| p.id == "{g}").unwrap();
        assert_eq!(g.is_audit(), None);
        assert!(g.option_names().is_empty());
        assert!(options("0Xff").is_some());
    }

    #[test]
    fn unidentified_and_excess_activations_are_refused() {
        let mut inv = PolicyInventory::default();
        assert!(!inv.observe(&rec(3099, 0, &[("PolicyIdBuffer", "-")])));
        for i in 0..MAX_POLICIES {
            inv.observe(&rec(3099, 0, &[("PolicyID", &i.to_string())]));
        }
        assert!(!inv.observe(&rec(3099, 0, &[("PolicyID", "new")])));
        assert_eq!(inv.refused(), 2);
        assert_eq!(inv.policies().count(), MAX_POLICIES);
    }

    /// Maps a policy XML `<Option>` string to its bit index in `POLICY_OPTIONS`
    /// (#58: 3099 options XML matching).
    fn xml_option_bit(option_text: &str) -> u8 {
        crate::eventlog::os_ids::POLICY_XML_OPTIONS
            .iter()
            .find(|(_, label)| *label == option_text.trim())
            .map(|(bit, _)| *bit)
            .unwrap_or_else(|| panic!("unexpected SiPolicy XML option: {option_text}"))
    }

    /// Computes the expected `PolicyOptions` bitmask from a `<SiPolicy>` XML document.
    fn parse_policy_options_from_xml(policy_xml: &str) -> PolicyOptions {
        use crate::eventlog::os_ids::POLICY_XML_NS;
        let root = palisade_fileid::package::xml::parse(policy_xml.as_bytes()).unwrap();
        assert_eq!(root.name, "SiPolicy");
        let rules = root
            .child(&[POLICY_XML_NS], "Rules")
            .expect("<Rules> element");
        let mut mask = 0u32;
        for rule in rules.children.iter().filter(|c| c.name == "Rule") {
            for opt in rule.children.iter().filter(|c| c.name == "Option") {
                let bit = xml_option_bit(&opt.text);
                mask |= 1u32 << bit;
            }
        }
        PolicyOptions(mask)
    }

    fn build_policy_xml(options: &[&str]) -> String {
        use crate::eventlog::os_ids::POLICY_XML_NS;
        let rules: String = options
            .iter()
            .map(|o| format!("<Rule><Option>{o}</Option></Rule>"))
            .collect();
        format!(r#"<SiPolicy xmlns="{POLICY_XML_NS}"><Rules>{rules}</Rules></SiPolicy>"#)
    }

    #[test]
    fn event_3099_options_match_sipolicy_xml_fixtures() {
        use crate::eventlog::decode::decode;
        use crate::eventlog::os_ids::{EVENT_NS, POLICY_XML_OPTIONS};
        use palisade_core::codeintegrity::POLICY_OPTIONS;

        assert_eq!(POLICY_XML_OPTIONS.len(), POLICY_OPTIONS.len());
        for ((xml_bit, _), (core_bit, _)) in POLICY_XML_OPTIONS.iter().zip(POLICY_OPTIONS.iter()) {
            assert_eq!(xml_bit, core_bit);
        }

        // 1. Audit-mode UMCI policy with Managed Installer & No-Reboot update.
        let audit_xml = build_policy_xml(&[
            "Enabled:UMCI",
            "Enabled:Audit Mode",
            "Enabled:Managed Installer",
            "Enabled:Update Policy No Reboot",
            "Enabled:Allow Supplemental Policies",
        ]);
        let audit_opts = parse_policy_options_from_xml(&audit_xml);
        assert!(audit_opts.is_audit());
        assert!(audit_opts.is_user_mode());
        assert_eq!(audit_opts.unknown_bits(), 0);

        // 2. Enforced UMCI policy with Dynamic Code Security & Store Apps.
        let enforce_xml = build_policy_xml(&[
            "Enabled:UMCI",
            "Enabled:Boot Menu Protection",
            "Enabled:Dynamic Code Security",
            "Required:Enforce Store Applications",
            "Enabled:Update Policy No Reboot",
        ]);
        let enforce_opts = parse_policy_options_from_xml(&enforce_xml);
        assert!(!enforce_opts.is_audit());
        assert!(enforce_opts.is_user_mode());
        assert_eq!(enforce_opts.unknown_bits(), 0);

        // 3. Full coverage of all 20 POLICY_OPTIONS bits via XML fixture.
        let all_labels: Vec<&str> = POLICY_XML_OPTIONS.iter().map(|(_, s)| *s).collect();
        let all_xml = build_policy_xml(&all_labels);
        let all_opts = parse_policy_options_from_xml(&all_xml);
        assert_eq!(all_opts.names().count(), POLICY_OPTIONS.len());
        assert_eq!(all_opts.unknown_bits(), 0);

        // Decode matching 3099 events (decimal & hex) and verify PolicyInventory matches XML.
        let cases = [
            (
                "{11111111-1111-1111-1111-111111111111}",
                "AuditPolicy",
                format!("{}", audit_opts.0),
                audit_opts,
            ),
            (
                "{22222222-2222-2222-2222-222222222222}",
                "EnforcePolicy",
                format!("0x{:08x}", enforce_opts.0),
                enforce_opts,
            ),
            (
                "{33333333-3333-3333-3333-333333333333}",
                "AllOptionsPolicy",
                format!("0X{:X}", all_opts.0),
                all_opts,
            ),
        ];

        let mut inv = PolicyInventory::default();
        for (guid, name, opts_str, expected_opts) in cases {
            let ev_xml = format!(
                r#"<Event xmlns="{EVENT_NS}"><System><EventID>3099</EventID><TimeCreated SystemTime="2026-11-24T03:15:22Z"/><Channel>X-Windows-CodeIntegrity/Operational</Channel></System><EventData><Data Name="PolicyGUID">{guid}</Data><Data Name="PolicyIdBuffer">{name}</Data><Data Name="PolicyNameBuffer">{name}</Data><Data Name="Options">{opts_str}</Data></EventData></Event>"#
            );
            let decoded = decode(ev_xml.as_bytes()).unwrap();
            assert!(inv.observe(&decoded.record));
            let active = inv
                .policies()
                .find(|p| p.name.as_deref() == Some(name))
                .expect("policy observed");
            assert_eq!(active.options, Some(expected_opts));
            assert_eq!(active.is_audit(), Some(expected_opts.is_audit()));
            assert_eq!(
                active.option_names(),
                expected_opts.names().collect::<Vec<_>>()
            );
        }
    }
}
