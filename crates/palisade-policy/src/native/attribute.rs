//! Native event attribution: maps OS code integrity and legacy rule-collection
//! events back to the producing Palisade rule or `implicit_deny` (#90).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::{Guid, RuleId, VerificationError};
use serde::{Deserialize, Serialize};

use crate::native::ci::ir::{CertRoot, CiPolicy, FileRule, FileRuleKind};
use crate::native::rulecoll::ir::{RuleAction, RuleCollectionPolicy, RuleCondition};

/// Confidence level of a native-to-Palisade rule attribution (#90).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchConfidence {
    /// Unambiguous match (direct rule GUID, exact hash, or exact signer TBS + FileAttrib).
    Exact,
    /// High-likelihood match inferred from signer TBS/publisher, path or filename.
    Inferred,
    /// No compiled rule could be matched (for example implicit deny or unknown policy).
    Unknown,
}

/// Reason explaining the attribution outcome (#90).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributionReason {
    /// Matched a compiled allow or generic rule.
    MatchedRule,
    /// Matched an explicit deny rule in the compiled policy.
    ExplicitDeny,
    /// No rule matched in a known allowlist policy (candidate for E05 learning).
    ImplicitDeny,
    /// The event's `PolicyId` / `PolicyGUID` is not present in the index.
    UnknownPolicy,
}

/// Extracted facts from a native OS event used for attribution (#90).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NativeEventContext {
    /// Native policy GUID (`PolicyGUID` from 3076/3077/8028/8029/8039/8040).
    pub policy_guid: Option<Guid>,
    /// Native legacy rule GUID (`RuleId` from 8002–8025).
    pub rule_guid: Option<Guid>,
    /// Native rule name (`RuleNameBuffer`), if reported.
    pub rule_name: Option<String>,
    /// All observed hashes for the file (Authenticode SHA-256/SHA-1, flat, page, rule_hash).
    pub hashes: Vec<String>,
    /// Observed signer certificate TBS hashes (issuer and/or leaf, from 3089/8038).
    pub signer_tbs_hashes: Vec<String>,
    /// Observed leaf publisher CN (`PublisherName`).
    pub publisher_cn: Option<String>,
    /// Observed `OriginalFileName`.
    pub original_filename: Option<String>,
    /// Observed `InternalName`.
    pub internal_name: Option<String>,
    /// Observed `ProductName`.
    pub product_name: Option<String>,
    /// Observed file path.
    pub file_path: Option<String>,
    /// Observed `PackageFamilyName`.
    pub package_family_name: Option<String>,
    /// Optional decoded OS verification error from event 3089.
    pub verification_error: Option<VerificationError>,
}

/// Attribution result tying a native OS event back to Palisade policy (#90).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleAttribution {
    /// Policy GUID that decided, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_guid: Option<Guid>,
    /// Producing Palisade rule ID, or `None` for implicit deny / unknown policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub palisade_rule_id: Option<RuleId>,
    /// Native symbolic rule/signer ID or rule GUID that matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_rule_id: Option<String>,
    /// Confidence of the attribution.
    pub confidence: MatchConfidence,
    /// Classification of the attribution (`matched_rule`, `explicit_deny`, `implicit_deny`, `unknown_policy`).
    pub reason: AttributionReason,
    /// Optional human remediation hint derived from [`VerificationError::remediation_hint`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation_hint: Option<&'static str>,
    /// Human-readable explanation.
    pub detail: String,
}

#[derive(Clone, Debug)]
struct IndexedHashRule {
    native_id: String,
    is_deny: bool,
    palisade_rule_id: Option<RuleId>,
}

#[derive(Clone, Debug)]
struct IndexedSignerEntry {
    signer_id: String,
    is_deny: bool,
    cert_publisher: Option<String>,
    palisade_rule_id: Option<RuleId>,
    file_attribs: Vec<IndexedFileAttrib>,
}

#[derive(Clone, Debug)]
struct IndexedFileAttrib {
    rule_id: String,
    file_name: Option<String>,
    internal_name: Option<String>,
    product_name: Option<String>,
    palisade_rule_id: Option<RuleId>,
}

#[derive(Clone, Debug)]
struct IndexedPathOrNameRule {
    native_id: String,
    is_deny: bool,
    file_path: Option<String>,
    file_name: Option<String>,
    package_family_name: Option<String>,
    palisade_rule_id: Option<RuleId>,
}

#[derive(Clone, Debug, Default)]
struct PolicyIndexUnit {
    by_hash: BTreeMap<String, Vec<IndexedHashRule>>,
    by_signer_tbs: BTreeMap<String, Vec<IndexedSignerEntry>>,
    path_or_name_rules: Vec<IndexedPathOrNameRule>,
}

#[derive(Clone, Debug)]
struct IndexedRuleCollEntry {
    rule_guid: Guid,
    is_deny: bool,
    palisade_rule_id: Option<RuleId>,
}

/// Compiled native rule index supporting fast attribution across one or more
/// code integrity and legacy rule-collection policies (#90).
#[derive(Clone, Debug, Default)]
pub struct CompiledRuleIndex {
    ci_units: BTreeMap<Guid, PolicyIndexUnit>,
    rulecoll_by_guid: BTreeMap<Guid, IndexedRuleCollEntry>,
}

impl CompiledRuleIndex {
    /// Creates an empty index.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Indexes a compiled [`CiPolicy`] under its `policy_id`.
    pub fn index_ci_policy(&mut self, policy: &CiPolicy) {
        let mut unit = PolicyIndexUnit::default();
        let rules_by_id: BTreeMap<&str, &FileRule> = policy
            .file_rules
            .iter()
            .map(|r| (r.id.as_str(), r))
            .collect();

        // Collect which signers are denied in any scenario.
        let mut denied_signer_ids: BTreeSet<&str> = BTreeSet::new();
        for sc in &policy.scenarios {
            for set in [
                &sc.product_signers,
                &sc.test_signers,
                &sc.test_signing_signers,
            ] {
                for d in &set.denied_signers {
                    denied_signer_ids.insert(d.signer_id.as_str());
                }
            }
        }

        for fr in &policy.file_rules {
            if fr.kind == FileRuleKind::FileAttrib {
                continue;
            }
            let is_deny = fr.kind == FileRuleKind::Deny;
            let backref = fr.backref.as_ref().map(|b| b.palisade_rule_id);
            if let Some(h) = &fr.hash {
                unit.by_hash
                    .entry(h.to_ascii_uppercase())
                    .or_default()
                    .push(IndexedHashRule {
                        native_id: fr.id.clone(),
                        is_deny,
                        palisade_rule_id: backref,
                    });
            }
            if fr.file_path.is_some() || fr.file_name.is_some() || fr.package_family_name.is_some()
            {
                unit.path_or_name_rules.push(IndexedPathOrNameRule {
                    native_id: fr.id.clone(),
                    is_deny,
                    file_path: fr.file_path.clone(),
                    file_name: fr.file_name.clone(),
                    package_family_name: fr.package_family_name.clone(),
                    palisade_rule_id: backref,
                });
            }
        }

        for signer in &policy.signers {
            let CertRoot::Tbs(tbs) = &signer.cert_root else {
                continue;
            };
            let is_deny = denied_signer_ids.contains(signer.id.as_str());
            let mut file_attribs = Vec::new();
            for fa_id in &signer.file_attrib_refs {
                if let Some(fa) = rules_by_id.get(fa_id.as_str()) {
                    file_attribs.push(IndexedFileAttrib {
                        rule_id: fa.id.clone(),
                        file_name: fa.file_name.clone(),
                        internal_name: fa.internal_name.clone(),
                        product_name: fa.product_name.clone(),
                        palisade_rule_id: fa.backref.as_ref().map(|b| b.palisade_rule_id),
                    });
                }
            }
            unit.by_signer_tbs
                .entry(tbs.to_ascii_uppercase())
                .or_default()
                .push(IndexedSignerEntry {
                    signer_id: signer.id.clone(),
                    is_deny,
                    cert_publisher: signer.cert_publisher.clone(),
                    palisade_rule_id: signer.backref.as_ref().map(|b| b.palisade_rule_id),
                    file_attribs,
                });
        }

        self.ci_units.insert(policy.policy_id, unit);
    }

    /// Indexes a compiled legacy [`RuleCollectionPolicy`] by each rule's GUID.
    pub fn index_rulecoll_policy(&mut self, policy: &RuleCollectionPolicy) {
        for col in &policy.collections {
            for rule in &col.rules {
                self.rulecoll_by_guid.insert(
                    rule.id,
                    IndexedRuleCollEntry {
                        rule_guid: rule.id,
                        is_deny: rule.action == RuleAction::Deny,
                        palisade_rule_id: rule.backref,
                    },
                );
                if let RuleCondition::Hash { hashes } = &rule.condition {
                    // Also index hash rules under NIL policy GUID for rulecoll hash attribution.
                    let unit = self.ci_units.entry(Guid::NIL).or_default();
                    for h in hashes {
                        let norm = h
                            .data
                            .strip_prefix("0x")
                            .or_else(|| h.data.strip_prefix("0X"))
                            .unwrap_or(&h.data)
                            .to_ascii_uppercase();
                        unit.by_hash.entry(norm).or_default().push(IndexedHashRule {
                            native_id: rule.id.to_braced_upper(),
                            is_deny: rule.action == RuleAction::Deny,
                            palisade_rule_id: rule.backref,
                        });
                    }
                }
            }
        }
    }

    /// Returns whether `policy_guid` is indexed.
    #[must_use]
    pub fn contains_policy(&self, policy_guid: Guid) -> bool {
        self.ci_units.contains_key(&policy_guid)
    }
}

/// Attributes a native OS code integrity or legacy rule-collection event back
/// to the producing Palisade rule (or `implicit_deny`; #90).
#[must_use]
pub fn attribute_native_event(
    index: &CompiledRuleIndex,
    event: &NativeEventContext,
) -> RuleAttribution {
    let hint = event.verification_error.map(|ve| ve.remediation_hint());

    // 1. Direct legacy rule-collection match by RuleId GUID.
    if let Some(rg) = event.rule_guid
        && let Some(entry) = index.rulecoll_by_guid.get(&rg)
    {
        return RuleAttribution {
            policy_guid: event.policy_guid,
            palisade_rule_id: entry.palisade_rule_id,
            native_rule_id: Some(entry.rule_guid.to_braced_upper()),
            confidence: MatchConfidence::Exact,
            reason: if entry.is_deny {
                AttributionReason::ExplicitDeny
            } else {
                AttributionReason::MatchedRule
            },
            remediation_hint: hint,
            detail: format!(
                "exact match on legacy rule-collection GUID {}",
                entry.rule_guid
            ),
        };
    }

    // 2. Locate the compiled code integrity unit (by policy_guid, or search all if absent).
    let units: Vec<(Guid, &PolicyIndexUnit)> = match event.policy_guid {
        Some(pg) => match index.ci_units.get(&pg) {
            Some(u) => vec![(pg, u)],
            None => {
                return RuleAttribution {
                    policy_guid: Some(pg),
                    palisade_rule_id: None,
                    native_rule_id: None,
                    confidence: MatchConfidence::Unknown,
                    reason: AttributionReason::UnknownPolicy,
                    remediation_hint: hint,
                    detail: format!(
                        "policy GUID {} is not present in the compiled rule index",
                        pg.to_braced_upper()
                    ),
                };
            }
        },
        None => index.ci_units.iter().map(|(g, u)| (*g, u)).collect(),
    };

    // 3. Search by hash first (prefers explicit deny over allow).
    for (pg, unit) in &units {
        let mut allow_candidate: Option<&IndexedHashRule> = None;
        for raw_hash in &event.hashes {
            let norm = raw_hash
                .strip_prefix("0x")
                .or_else(|| raw_hash.strip_prefix("0X"))
                .unwrap_or(raw_hash)
                .to_ascii_uppercase();
            if let Some(entries) = unit.by_hash.get(&norm) {
                if let Some(deny_entry) = entries.iter().find(|e| e.is_deny) {
                    return RuleAttribution {
                        policy_guid: Some(*pg),
                        palisade_rule_id: deny_entry.palisade_rule_id,
                        native_rule_id: Some(deny_entry.native_id.clone()),
                        confidence: MatchConfidence::Exact,
                        reason: AttributionReason::ExplicitDeny,
                        remediation_hint: hint,
                        detail: format!(
                            "exact hash match on explicit deny rule `{}`",
                            deny_entry.native_id
                        ),
                    };
                }
                if allow_candidate.is_none() {
                    allow_candidate = entries.first();
                }
            }
        }
        if let Some(entry) = allow_candidate {
            return RuleAttribution {
                policy_guid: Some(*pg),
                palisade_rule_id: entry.palisade_rule_id,
                native_rule_id: Some(entry.native_id.clone()),
                confidence: MatchConfidence::Exact,
                reason: AttributionReason::MatchedRule,
                remediation_hint: hint,
                detail: format!("exact hash match on rule `{}`", entry.native_id),
            };
        }
    }

    // 4. Search by signer TBS hash + FileAttrib (exact) or signer TBS alone (inferred).
    for (pg, unit) in &units {
        let mut inferred_signer: Option<&IndexedSignerEntry> = None;
        for tbs in &event.signer_tbs_hashes {
            let norm = tbs.to_ascii_uppercase();
            let Some(entries) = unit.by_signer_tbs.get(&norm) else {
                continue;
            };
            for s in entries {
                if let Some(pub_req) = &s.cert_publisher
                    && let Some(ev_pub) = &event.publisher_cn
                    && !pub_req.eq_ignore_ascii_case(ev_pub)
                {
                    continue;
                }
                // Check FileAttrib match (FilePublisher exact match).
                for fa in &s.file_attribs {
                    if file_attrib_matches(fa, event) {
                        return RuleAttribution {
                            policy_guid: Some(*pg),
                            palisade_rule_id: fa.palisade_rule_id.or(s.palisade_rule_id),
                            native_rule_id: Some(format!("{}/{}", s.signer_id, fa.rule_id)),
                            confidence: MatchConfidence::Exact,
                            reason: if s.is_deny {
                                AttributionReason::ExplicitDeny
                            } else {
                                AttributionReason::MatchedRule
                            },
                            remediation_hint: hint,
                            detail: format!(
                                "exact FilePublisher match on signer `{}` + FileAttrib `{}`",
                                s.signer_id, fa.rule_id
                            ),
                        };
                    }
                }
                if s.file_attribs.is_empty() && (inferred_signer.is_none() || s.is_deny) {
                    inferred_signer = Some(s);
                }
            }
        }
        if let Some(s) = inferred_signer {
            return RuleAttribution {
                policy_guid: Some(*pg),
                palisade_rule_id: s.palisade_rule_id,
                native_rule_id: Some(s.signer_id.clone()),
                confidence: MatchConfidence::Inferred,
                reason: if s.is_deny {
                    AttributionReason::ExplicitDeny
                } else {
                    AttributionReason::MatchedRule
                },
                remediation_hint: hint,
                detail: format!("inferred signer match on `{}`", s.signer_id),
            };
        }
    }

    // 5. Search by PFN, FilePath, or FileName (inferred).
    for (pg, unit) in &units {
        for r in &unit.path_or_name_rules {
            let pfn_hit = r
                .package_family_name
                .as_deref()
                .zip(event.package_family_name.as_deref())
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
            let name_hit = r
                .file_name
                .as_deref()
                .zip(event.original_filename.as_deref())
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
            let path_hit = r
                .file_path
                .as_deref()
                .zip(event.file_path.as_deref())
                .is_some_and(|(pat, actual)| {
                    let prefix = pat.trim_end_matches('*');
                    !prefix.is_empty()
                        && actual
                            .to_ascii_lowercase()
                            .starts_with(&prefix.to_ascii_lowercase())
                });
            if pfn_hit || name_hit || path_hit {
                return RuleAttribution {
                    policy_guid: Some(*pg),
                    palisade_rule_id: r.palisade_rule_id,
                    native_rule_id: Some(r.native_id.clone()),
                    confidence: MatchConfidence::Inferred,
                    reason: if r.is_deny {
                        AttributionReason::ExplicitDeny
                    } else {
                        AttributionReason::MatchedRule
                    },
                    remediation_hint: hint,
                    detail: format!("inferred attribute/path match on rule `{}`", r.native_id),
                };
            }
        }
    }

    // 6. No compiled rule matched inside a known policy -> implicit_deny (#90).
    RuleAttribution {
        policy_guid: event.policy_guid,
        palisade_rule_id: None,
        native_rule_id: None,
        confidence: MatchConfidence::Unknown,
        reason: AttributionReason::ImplicitDeny,
        remediation_hint: hint,
        detail: "no compiled rule matched; blocked by implicit deny (candidate for learning)"
            .into(),
    }
}

fn file_attrib_matches(fa: &IndexedFileAttrib, ev: &NativeEventContext) -> bool {
    let mut checked = false;
    if let Some(expected) = &fa.file_name {
        checked = true;
        if !ev
            .original_filename
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case(expected))
        {
            return false;
        }
    }
    if let Some(expected) = &fa.internal_name {
        checked = true;
        if !ev
            .internal_name
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case(expected))
        {
            return false;
        }
    }
    if let Some(expected) = &fa.product_name {
        checked = true;
        if !ev
            .product_name
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case(expected))
        {
            return false;
        }
    }
    checked
}

#[cfg(test)]
mod tests {
    use palisade_core::Uuid7;

    use crate::native::ci::ir::{DeniedSigner, Origin, RuleBackref, Signer, deterministic_guid};

    use super::*;

    fn rid(n: u8) -> RuleId {
        let mut b = [0u8; 16];
        b[6] = 0x70;
        b[8] = 0x80;
        b[15] = n;
        RuleId(Uuid7::from_bytes(b).unwrap())
    }

    #[test]
    fn attributes_hash_deny_filepublisher_deny_and_implicit_deny() {
        let pid = deterministic_guid("attr-policy");
        let mut policy = CiPolicy::new_base(pid, "Attr Test");

        let hash_rule_id = rid(1);
        let mut deny_hash = FileRule::new("ID_DENY_D_HASH", FileRuleKind::Deny);
        deny_hash.hash = Some("DE".repeat(32));
        deny_hash.backref = Some(RuleBackref {
            palisade_rule_id: hash_rule_id,
            source_policy: None,
        });

        let fp_rule_id = rid(2);
        let mut fa = FileRule::new("ID_FILEATTRIB_F_1", FileRuleKind::FileAttrib);
        fa.file_name = Some("badtool.exe".into());
        fa.backref = Some(RuleBackref {
            palisade_rule_id: fp_rule_id,
            source_policy: None,
        });
        policy.file_rules.extend([deny_hash, fa]);

        policy.signers.push(Signer {
            id: "ID_SIGNER_S_DENY".into(),
            name: "Bad Vendor".into(),
            sign_time_after: None,
            cert_root: CertRoot::Tbs("AB".repeat(32)),
            cert_ekus: Vec::new(),
            cert_issuer: None,
            cert_publisher: Some("Bad Corp".into()),
            cert_oem_id: None,
            file_attrib_refs: vec!["ID_FILEATTRIB_F_1".into()],
            comment: None,
            origin: Origin::Palisade,
            backref: Some(RuleBackref {
                palisade_rule_id: fp_rule_id,
                source_policy: None,
            }),
        });
        policy.scenarios[1]
            .product_signers
            .denied_signers
            .push(DeniedSigner {
                signer_id: "ID_SIGNER_S_DENY".into(),
                except_allow_rules: Vec::new(),
            });

        let mut index = CompiledRuleIndex::new();
        index.index_ci_policy(&policy);

        // 1. Hash deny exact match
        let attr_hash = attribute_native_event(
            &index,
            &NativeEventContext {
                policy_guid: Some(pid),
                hashes: vec!["de".repeat(32)],
                verification_error: Some(VerificationError::ExplicitlyDenied),
                ..Default::default()
            },
        );
        assert_eq!(attr_hash.palisade_rule_id, Some(hash_rule_id));
        assert_eq!(attr_hash.confidence, MatchConfidence::Exact);
        assert_eq!(attr_hash.reason, AttributionReason::ExplicitDeny);
        assert!(attr_hash.remediation_hint.is_some());

        // 2. FilePublisher deny exact match
        let attr_fp = attribute_native_event(
            &index,
            &NativeEventContext {
                policy_guid: Some(pid),
                signer_tbs_hashes: vec!["ab".repeat(32)],
                publisher_cn: Some("Bad Corp".into()),
                original_filename: Some("badtool.exe".into()),
                ..Default::default()
            },
        );
        assert_eq!(attr_fp.palisade_rule_id, Some(fp_rule_id));
        assert_eq!(attr_fp.confidence, MatchConfidence::Exact);
        assert_eq!(attr_fp.reason, AttributionReason::ExplicitDeny);

        // 3. Unmatched file in known policy -> implicit_deny
        let attr_implicit = attribute_native_event(
            &index,
            &NativeEventContext {
                policy_guid: Some(pid),
                hashes: vec!["99".repeat(32)],
                verification_error: Some(VerificationError::UnsupportedKeyAlgorithm),
                ..Default::default()
            },
        );
        assert_eq!(attr_implicit.palisade_rule_id, None);
        assert_eq!(attr_implicit.reason, AttributionReason::ImplicitDeny);
        assert_eq!(
            attr_implicit.remediation_hint,
            Some("ECC signatures unsupported for signer rules — use hash rule.")
        );

        // 4. Unknown policy GUID
        let attr_unknown = attribute_native_event(
            &index,
            &NativeEventContext {
                policy_guid: Some(deterministic_guid("other-policy")),
                ..Default::default()
            },
        );
        assert_eq!(attr_unknown.reason, AttributionReason::UnknownPolicy);
    }

    #[test]
    fn attributes_rulecoll_guid_hash_allow_inferred_signer_and_path_name_pfn() {
        let pid = deterministic_guid("attr-policy-2");
        let mut policy = CiPolicy::new_base(pid, "Attr Full");

        let allow_hash_rid = rid(10);
        let mut allow_hash = FileRule::new("ID_ALLOW_A_HASH", FileRuleKind::Allow);
        allow_hash.hash = Some("11".repeat(32));
        allow_hash.backref = Some(RuleBackref {
            palisade_rule_id: allow_hash_rid,
            source_policy: None,
        });

        let pfn_rid = rid(11);
        let mut pfn_rule = FileRule::new("ID_ALLOW_A_PFN", FileRuleKind::Allow);
        pfn_rule.package_family_name = Some("Contoso.App_8wekyb3d8bbwe".into());
        pfn_rule.backref = Some(RuleBackref {
            palisade_rule_id: pfn_rid,
            source_policy: None,
        });

        let name_rid = rid(12);
        let mut name_rule = FileRule::new("ID_DENY_D_NAME", FileRuleKind::Deny);
        name_rule.file_name = Some("evil.exe".into());
        name_rule.backref = Some(RuleBackref {
            palisade_rule_id: name_rid,
            source_policy: None,
        });

        let path_rid = rid(13);
        let mut path_rule = FileRule::new("ID_ALLOW_A_PATH", FileRuleKind::Allow);
        path_rule.file_path = Some("C:\\Program Files\\Corp\\*".into());
        path_rule.backref = Some(RuleBackref {
            palisade_rule_id: path_rid,
            source_policy: None,
        });

        let fa_rid = rid(14);
        let mut fa = FileRule::new("ID_FILEATTRIB_F_2", FileRuleKind::FileAttrib);
        fa.file_name = Some("suite.exe".into());
        fa.internal_name = Some("suite".into());
        fa.product_name = Some("CorpSuite".into());
        fa.backref = Some(RuleBackref {
            palisade_rule_id: fa_rid,
            source_policy: None,
        });

        policy
            .file_rules
            .extend([allow_hash, pfn_rule, name_rule, path_rule, fa]);

        let pub_rid = rid(15);
        policy.signers.push(Signer {
            id: "ID_SIGNER_S_WELLKNOWN".into(),
            name: "Wellknown".into(),
            cert_root: CertRoot::Wellknown(0x03),
            cert_publisher: None,
            cert_ekus: Vec::new(),
            cert_issuer: None,
            cert_oem_id: None,
            file_attrib_refs: Vec::new(),
            sign_time_after: None,
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });
        policy.signers.push(Signer {
            id: "ID_SIGNER_S_PUB".into(),
            name: "Pub".into(),
            cert_root: CertRoot::Tbs("22".repeat(32)),
            cert_publisher: Some("Corp Inc".into()),
            cert_ekus: Vec::new(),
            cert_issuer: None,
            cert_oem_id: None,
            file_attrib_refs: Vec::new(),
            sign_time_after: None,
            comment: None,
            origin: Origin::Palisade,
            backref: Some(RuleBackref {
                palisade_rule_id: pub_rid,
                source_policy: None,
            }),
        });
        policy.signers.push(Signer {
            id: "ID_SIGNER_S_FP".into(),
            name: "FilePub".into(),
            cert_root: CertRoot::Tbs("33".repeat(32)),
            cert_publisher: Some("Suite Corp".into()),
            cert_ekus: Vec::new(),
            cert_issuer: None,
            cert_oem_id: None,
            file_attrib_refs: vec!["ID_FILEATTRIB_F_2".into(), "ID_MISSING_FA".into()],
            sign_time_after: None,
            comment: None,
            origin: Origin::Palisade,
            backref: Some(RuleBackref {
                palisade_rule_id: fa_rid,
                source_policy: None,
            }),
        });

        let mut index = CompiledRuleIndex::new();
        index.index_ci_policy(&policy);
        assert!(index.contains_policy(pid));
        assert!(!index.contains_policy(deterministic_guid("missing-policy")));

        let rc_allow_id = deterministic_guid("rc-allow");
        let rc_deny_id = deterministic_guid("rc-deny");
        let rc_rid_allow = rid(20);
        let rc_rid_deny = rid(21);
        let rc_policy = crate::native::rulecoll::RuleCollectionPolicy {
            version: 1,
            collections: vec![crate::native::rulecoll::RuleCollection {
                collection_type: crate::native::rulecoll::CollectionType::Exe,
                enforcement_mode: crate::native::rulecoll::EnforcementMode::Enabled,
                rules: vec![
                    crate::native::rulecoll::RuleCollectionRule {
                        id: rc_allow_id,
                        name: "RC Allow".into(),
                        description: String::new(),
                        user_or_group_sid: "S-1-1-0".into(),
                        action: RuleAction::Allow,
                        condition: RuleCondition::Path {
                            path: "%PROGRAMFILES%\\*".into(),
                        },
                        exceptions: Vec::new(),
                        backref: Some(rc_rid_allow),
                    },
                    crate::native::rulecoll::RuleCollectionRule {
                        id: rc_deny_id,
                        name: "RC Deny Hash".into(),
                        description: String::new(),
                        user_or_group_sid: "S-1-1-0".into(),
                        action: RuleAction::Deny,
                        condition: RuleCondition::Hash {
                            hashes: vec![crate::native::rulecoll::FileHashEntry {
                                algorithm: crate::native::rulecoll::HashAlgorithm::Sha256,
                                data: format!("0x{}", "44".repeat(32)),
                                source_file_name: None,
                                source_file_length: None,
                            }],
                        },
                        exceptions: Vec::new(),
                        backref: Some(rc_rid_deny),
                    },
                ],
                extensions: None,
            }],
            policy_extensions: Vec::new(),
        };
        index.index_rulecoll_policy(&rc_policy);

        let a_rc_allow = attribute_native_event(
            &index,
            &NativeEventContext {
                rule_guid: Some(rc_allow_id),
                ..Default::default()
            },
        );
        assert_eq!(a_rc_allow.confidence, MatchConfidence::Exact);
        assert_eq!(a_rc_allow.reason, AttributionReason::MatchedRule);
        assert_eq!(a_rc_allow.palisade_rule_id, Some(rc_rid_allow));

        let a_rc_deny = attribute_native_event(
            &index,
            &NativeEventContext {
                rule_guid: Some(rc_deny_id),
                ..Default::default()
            },
        );
        assert_eq!(a_rc_deny.reason, AttributionReason::ExplicitDeny);
        assert_eq!(a_rc_deny.palisade_rule_id, Some(rc_rid_deny));

        let a_hash = attribute_native_event(
            &index,
            &NativeEventContext {
                hashes: vec![format!("0x{}", "11".repeat(32))],
                ..Default::default()
            },
        );
        assert_eq!(a_hash.confidence, MatchConfidence::Exact);
        assert_eq!(a_hash.reason, AttributionReason::MatchedRule);
        assert_eq!(a_hash.palisade_rule_id, Some(allow_hash_rid));

        let a_pub_mismatch = attribute_native_event(
            &index,
            &NativeEventContext {
                policy_guid: Some(pid),
                signer_tbs_hashes: vec!["22".repeat(32), "99".repeat(32)],
                publisher_cn: Some("Other Vendor".into()),
                ..Default::default()
            },
        );
        assert_eq!(a_pub_mismatch.reason, AttributionReason::ImplicitDeny);

        let a_pub_ok = attribute_native_event(
            &index,
            &NativeEventContext {
                policy_guid: Some(pid),
                signer_tbs_hashes: vec!["22".repeat(32)],
                publisher_cn: Some("corp inc".into()),
                ..Default::default()
            },
        );
        assert_eq!(a_pub_ok.confidence, MatchConfidence::Inferred);
        assert_eq!(a_pub_ok.reason, AttributionReason::MatchedRule);
        assert_eq!(a_pub_ok.palisade_rule_id, Some(pub_rid));

        for (fname, iname, pname, expected_reason) in [
            (
                "wrong.exe",
                "suite",
                "CorpSuite",
                AttributionReason::ImplicitDeny,
            ),
            (
                "suite.exe",
                "wrong",
                "CorpSuite",
                AttributionReason::ImplicitDeny,
            ),
            (
                "suite.exe",
                "suite",
                "WrongProd",
                AttributionReason::ImplicitDeny,
            ),
            (
                "suite.exe",
                "suite",
                "CorpSuite",
                AttributionReason::MatchedRule,
            ),
        ] {
            let attr = attribute_native_event(
                &index,
                &NativeEventContext {
                    policy_guid: Some(pid),
                    signer_tbs_hashes: vec!["33".repeat(32)],
                    publisher_cn: Some("Suite Corp".into()),
                    original_filename: Some(fname.into()),
                    internal_name: Some(iname.into()),
                    product_name: Some(pname.into()),
                    ..Default::default()
                },
            );
            assert_eq!(attr.reason, expected_reason);
        }

        let a_pfn = attribute_native_event(
            &index,
            &NativeEventContext {
                policy_guid: Some(pid),
                package_family_name: Some("contoso.app_8wekyb3d8bbwe".into()),
                ..Default::default()
            },
        );
        assert_eq!(a_pfn.confidence, MatchConfidence::Inferred);
        assert_eq!(a_pfn.palisade_rule_id, Some(pfn_rid));

        let a_name = attribute_native_event(
            &index,
            &NativeEventContext {
                policy_guid: Some(pid),
                original_filename: Some("EVIL.EXE".into()),
                ..Default::default()
            },
        );
        assert_eq!(a_name.reason, AttributionReason::ExplicitDeny);
        assert_eq!(a_name.palisade_rule_id, Some(name_rid));

        let a_path = attribute_native_event(
            &index,
            &NativeEventContext {
                policy_guid: Some(pid),
                file_path: Some("c:\\program files\\corp\\app.exe".into()),
                ..Default::default()
            },
        );
        assert_eq!(a_path.reason, AttributionReason::MatchedRule);
        assert_eq!(a_path.palisade_rule_id, Some(path_rid));
    }
}
