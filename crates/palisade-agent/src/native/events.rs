//! Which Palisade rule an OS decision came from (#90).
//!
//! The OS records what its code integrity policy blocked or would have
//! blocked, naming the policy by GUID and the file by its hashes and signers.
//! [`NativeRules`] knows the policies the agent deployed, so the event log
//! ingestion can put the Palisade policy and rule on the event. A block with
//! no rule is the policy's own default: nothing allowed the file.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Mutex, PoisonError, RwLock};

use palisade_core::{Guid, PolicyId, RuleId};
use palisade_policy::native::attribute::{
    AttributionReason, CompiledRuleIndex, NativeEventContext, attribute_native_event,
};
use palisade_proto::events::{Event, Name, Outcome, PolicyRef, Sha256Hex};

use crate::native::enforcer::Deployed;

/// How many deployments are remembered. An event can arrive after the policy
/// that caused it was replaced.
const REMEMBERED: usize = 4;
/// How many stopped files wait to be looked at.
const MAX_WAITING: usize = 256;

#[derive(Debug)]
struct Known {
    ids: Vec<Guid>,
    digest: String,
    index: CompiledRuleIndex,
    policy_id: PolicyId,
    policy_name: String,
    version: u64,
    bundle: Option<Sha256Hex>,
    names: BTreeMap<RuleId, String>,
}

/// The rules of the policies the agent deployed, and the files they stopped.
#[derive(Debug, Default)]
pub struct NativeRules {
    known: RwLock<VecDeque<Known>>,
    stopped: Mutex<VecDeque<StoppedFile>>,
    /// The rules the deployed policy does not hold. `None` while none is
    /// deployed.
    unheld: RwLock<Option<BTreeSet<RuleId>>>,
    wake: tokio::sync::Notify,
}

/// A file one of Palisade's policies blocked, or would have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoppedFile {
    /// Its path, as the OS log gives it.
    pub path: String,
    /// A rule denies it. Otherwise nothing allows it.
    pub denied: bool,
    /// It did not run.
    pub blocked: bool,
}

/// Who decided an OS event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decider {
    /// One of Palisade's policies.
    Palisade,
    /// Another policy, or none that the event names.
    Other,
}

impl NativeRules {
    /// Remembers `deployed`, whose rules have these names.
    pub fn remember(&self, deployed: &Deployed, names: BTreeMap<RuleId, String>) {
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        if known
            .front()
            .is_some_and(|k| k.digest == deployed.digest && k.version == deployed.policy.version)
        {
            return;
        }
        let mut index = CompiledRuleIndex::new();
        for unit in &deployed.units {
            index.index_ci_policy(unit);
        }
        known.push_front(Known {
            ids: deployed.units.iter().map(|u| u.policy_id).collect(),
            digest: deployed.digest.clone(),
            index,
            policy_id: deployed.policy.id,
            policy_name: deployed.policy.name.clone(),
            version: deployed.policy.version,
            bundle: deployed
                .policy
                .bundle
                .as_deref()
                .and_then(|h| h.parse().ok()),
            names,
        });
        known.truncate(REMEMBERED);
    }

    /// Says which rules the deployed policy does not hold, or that none is
    /// deployed.
    pub fn set_deployed(&self, unheld: Option<BTreeSet<RuleId>>) {
        *self.unheld.write().unwrap_or_else(PoisonError::into_inner) = unheld;
    }

    /// Whether the OS decides, and logs, what `rule` would stop, or for
    /// `None` what no rule allows. The agent's own observation of the same
    /// file then says nothing new.
    pub fn os_decides(&self, rule: Option<RuleId>) -> bool {
        self.unheld
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|unheld| rule.is_none_or(|r| !unheld.contains(&r)))
    }

    /// Puts the Palisade policy and rule that decided on `event`, if one of
    /// Palisade's policies did.
    pub fn attribute(&self, event: &mut Event) -> Decider {
        let Some(guid) = event
            .native
            .as_ref()
            .and_then(|n| n.policy_guid.as_ref())
            .and_then(|g| Guid::parse_lenient(&g.to_string()).ok())
        else {
            return Decider::Other;
        };
        let known = self.known.read().unwrap_or_else(PoisonError::into_inner);
        let Some(policy) = known.iter().find(|k| k.ids.contains(&guid)) else {
            return Decider::Other;
        };
        let decided = attribute_native_event(&policy.index, &context(event, guid));
        // An allow rule that names the file did not decide a block: the OS
        // did not accept it, for example for a path a user can write.
        let rule = decided
            .palisade_rule_id
            .filter(|_| decided.reason == AttributionReason::ExplicitDeny);
        event.policy = Some(PolicyRef {
            id: Some(policy.policy_id),
            name: Name::new(policy.policy_name.clone()).ok(),
            version: (policy.version > 0).then_some(policy.version),
            hash: policy.bundle,
            rule_id: rule,
            rule_name: rule
                .and_then(|r| policy.names.get(&r))
                .and_then(|n| Name::new(n.clone()).ok()),
            rule_type: if rule.is_some() {
                None
            } else {
                "implicit_deny".parse().ok()
            },
            ..PolicyRef::default()
        });
        drop(known);
        if matches!(event.outcome, Outcome::Blocked | Outcome::Audited) {
            self.note_stopped(event, rule.is_some());
        }
        Decider::Palisade
    }

    fn note_stopped(&self, event: &Event, denied: bool) {
        let Some(path) = event
            .file
            .as_ref()
            .and_then(|f| f.path_normalised.as_ref().or(f.path.as_ref()))
        else {
            return;
        };
        let mut waiting = self.stopped.lock().unwrap_or_else(PoisonError::into_inner);
        if waiting.iter().any(|b| b.path == path.as_str()) {
            return;
        }
        if waiting.len() >= MAX_WAITING {
            waiting.pop_front();
        }
        waiting.push_back(StoppedFile {
            path: path.as_str().to_owned(),
            denied,
            blocked: event.outcome == Outcome::Blocked,
        });
        drop(waiting);
        self.wake.notify_one();
    }

    /// The files stopped since the last call.
    pub fn take_stopped(&self) -> Vec<StoppedFile> {
        self.stopped
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
            .collect()
    }

    /// Resolves when a file has been stopped since the last call.
    pub async fn stopped(&self) {
        self.wake.notified().await;
    }
}

fn context(event: &Event, guid: Guid) -> NativeEventContext {
    let text = |n: &Option<Name>| n.as_ref().map(|n| n.as_str().to_owned());
    let mut out = NativeEventContext {
        policy_guid: Some(guid),
        ..NativeEventContext::default()
    };
    let Some(file) = &event.file else {
        return out;
    };
    let h = &file.hashes;
    out.hashes = [
        h.authenticode_sha256.as_ref().map(ToString::to_string),
        h.sha256.as_ref().map(ToString::to_string),
        h.authenticode_sha1.as_ref().map(ToString::to_string),
        h.sha1.as_ref().map(ToString::to_string),
    ]
    .into_iter()
    .flatten()
    .collect();
    for signer in file.signers.iter() {
        out.signer_tbs_hashes.extend(
            [&signer.tbs_hash, &signer.issuer_tbs_hash]
                .into_iter()
                .flatten()
                .map(ToString::to_string),
        );
        if out.publisher_cn.is_none() {
            out.publisher_cn = text(&signer.publisher);
        }
    }
    out.original_filename = text(&file.version_info.original_filename);
    out.internal_name = text(&file.version_info.internal_name);
    out.product_name = text(&file.version_info.product_name);
    out.file_path = file
        .path_normalised
        .as_ref()
        .or(file.path.as_ref())
        .map(|p| p.as_str().to_owned());
    out
}

#[cfg(test)]
mod tests;
