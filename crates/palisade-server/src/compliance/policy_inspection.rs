//! `policy_inspection` evaluators (#208): static analysis of the policy each
//! host runs.
//!
//! [`PolicyInspector`] checks every host's effective policy document with a
//! [`Check`] and reports a pass or fail per host, with the policy ID and
//! revision as evidence. A host whose policy mode is not `enforce` is
//! flagged as in audit mode, so it never passes an enforcement control.
//!
//! [`recommended_blocklist`] is the check behind `policy.recommended_blocklist`
//! (ISM-1544): the policy assigns a non-empty, mandatory blocklist rule set
//! in [`RECOMMENDED_BLOCKLIST_CATEGORY`]. A mandatory blocklist is evaluated
//! in the non-overridable mandatory-deny tier (ADR 0004), so it overrides
//! every allow. Removing it from the policy fails the check on the next
//! evaluation.

use std::sync::Arc;

use palisade_policy::model::{Mode, PolicyDocument, RuleSetKind};

use super::evaluators::{
    Evaluator, EvidenceKind, EvidenceRef, Observation, Observing, Request, Status, Subject,
    SubjectResult,
};

/// The `category_path` of the rule set that carries the OS vendor's
/// recommended block rules (#87).
pub const RECOMMENDED_BLOCKLIST_CATEGORY: &str = "Blocklist/Recommended";

/// The `category_path` of the rule set that carries the OS vendor's
/// vulnerable driver blocklist (#87).
pub const VULNERABLE_DRIVER_BLOCKLIST_CATEGORY: &str = "Blocklist/VulnerableDriver";

/// A policy check: `Ok` with what was found, or `Err` with why it fails.
pub type Check = fn(&PolicyDocument) -> Result<String, String>;

/// One host and the effective policy it runs.
#[derive(Clone, Debug)]
pub struct HostPolicy {
    /// The host.
    pub subject: Subject,
    /// Its effective policy.
    pub document: Arc<PolicyDocument>,
}

/// Runs a [`Check`] over every host's policy.
#[derive(Clone, Debug)]
pub struct PolicyInspector {
    /// The catalogue evaluator ID.
    pub id: &'static str,
    /// The check.
    pub check: Check,
    /// The hosts to inspect.
    pub hosts: Vec<HostPolicy>,
}

impl PolicyInspector {
    /// The `policy.recommended_blocklist` evaluator.
    #[must_use]
    pub fn recommended_blocklist(hosts: Vec<HostPolicy>) -> Self {
        Self {
            id: "policy.recommended_blocklist",
            check: recommended_blocklist,
            hosts,
        }
    }

    /// The `policy.vulnerable_driver_blocklist` evaluator.
    #[must_use]
    pub fn vulnerable_driver_blocklist(hosts: Vec<HostPolicy>) -> Self {
        Self {
            id: "policy.vulnerable_driver_blocklist",
            check: vulnerable_driver_blocklist,
            hosts,
        }
    }

    /// Inspects every host now.
    #[must_use]
    pub fn inspect(&self) -> Observation {
        let results = self
            .hosts
            .iter()
            .map(|host| {
                let policy = &host.document.policy;
                let status = match (self.check)(&host.document) {
                    Ok(_) => Status::Pass,
                    Err(_) => Status::Fail,
                };
                SubjectResult {
                    subject: host.subject,
                    status,
                    audit_mode: policy.mode != Mode::Enforce,
                    evidence_refs: vec![EvidenceRef::new(
                        EvidenceKind::PolicyRevision,
                        format!("{}@{}", policy.id, policy.revision),
                    )],
                }
            })
            .collect();
        Observation::Results {
            results,
            evidence_refs: Vec::new(),
        }
    }
}

impl Evaluator for PolicyInspector {
    fn id(&self) -> &str {
        self.id
    }

    fn observe<'a>(&'a self, _request: &'a Request) -> Observing<'a> {
        Box::pin(async move { self.inspect() })
    }
}

/// ISM-1544: a non-empty mandatory blocklist in
/// [`RECOMMENDED_BLOCKLIST_CATEGORY`] is assigned by the policy.
///
/// # Errors
///
/// Why the policy fails.
pub fn recommended_blocklist(document: &PolicyDocument) -> Result<String, String> {
    mandatory_blocklist(document, RECOMMENDED_BLOCKLIST_CATEGORY)
}

/// ISM-1659: a non-empty mandatory blocklist in
/// [`VULNERABLE_DRIVER_BLOCKLIST_CATEGORY`] is assigned by the policy.
///
/// # Errors
///
/// Why the policy fails.
pub fn vulnerable_driver_blocklist(document: &PolicyDocument) -> Result<String, String> {
    mandatory_blocklist(document, VULNERABLE_DRIVER_BLOCKLIST_CATEGORY)
}

fn mandatory_blocklist(document: &PolicyDocument, category: &str) -> Result<String, String> {
    let assigned = &document.policy.rule_sets;
    let found = document.rule_sets.iter().find(|set| {
        assigned.contains(&set.id)
            && set.kind == RuleSetKind::Blocklist
            && set.category_path.as_deref() == Some(category)
    });
    match found {
        None => Err(format!("no `{category}` blocklist is assigned")),
        Some(set) if !set.mandatory => Err(format!(
            "the `{category}` blocklist is not mandatory, so an allow could override it"
        )),
        Some(set) if !set.rules.iter().any(|r| r.enabled) => {
            Err(format!("the `{category}` blocklist has no enabled rules"))
        }
        Some(set) => Ok(format!(
            "rule set {} ({} rules) in the mandatory-deny tier",
            set.id,
            set.rules.len()
        )),
    }
}
