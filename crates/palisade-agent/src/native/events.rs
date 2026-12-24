//! Which Palisade rule an OS decision came from (#90).
//!
//! The OS records what its code integrity policy blocked or would have
//! blocked, naming the policy by GUID and the file by its hashes and signers.
//! [`NativeRules`] knows the policies the agent deployed, so the event log
//! ingestion can put the Palisade policy and rule on the event. A block with
//! no rule is the policy's own default: nothing allowed the file.
//!
//! A policy keeps its GUID from version to version, and its events can arrive
//! late. The event also carries the hash of the policy file that decided, and
//! only that says which version it was.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError, RwLock};

use palisade_core::codeintegrity::VersionEx;
use palisade_core::{Guid, ObjectType, PolicyId, RuleId};
use palisade_policy::native::attribute::{
    AttributionReason, CompiledRuleIndex, NativeEventContext, attribute_native_event,
};
use palisade_policy::native::ci::bin::compile_cip;
use palisade_proto::events::{Event, Name, Outcome, PolicyRef, Sha256Hex};

use crate::native::enforcer::Deployed;
use crate::native::rollback::sha256_lower;

/// How many deployments are remembered. An event can arrive after the policy
/// that caused it was replaced.
const REMEMBERED: usize = 4;
/// How many stopped files wait to be looked at.
const MAX_WAITING: usize = 256;

#[derive(Debug)]
struct Known {
    ids: Vec<Guid>,
    /// Tells deployments apart: what the policy says, and its number.
    stamp: (String, Option<VersionEx>),
    /// SHA-256 of each deployed file, which is what the OS logs.
    files: Vec<String>,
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
    /// What the deployed policy decides. `None` while none is deployed.
    coverage: RwLock<Option<Coverage>>,
    /// The agent reads the OS log these decisions are in.
    collecting: AtomicBool,
    wake: tokio::sync::Notify,
}

/// Which decisions of one policy version the OS makes, and logs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Coverage {
    /// The bundle's version.
    pub version: u64,
    /// The bundle's SHA-256, in hex.
    pub bundle: Option<String>,
    /// The rules the native policy does not hold.
    pub unheld: BTreeSet<RuleId>,
    /// The kinds of file it stops when no rule allows them.
    pub default_deny: Vec<ObjectType>,
}

/// A file one of Palisade's policies blocked, or would have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoppedFile {
    /// Its path, as the OS log gives it.
    pub path: String,
    /// A rule denies it. Otherwise nothing allows it.
    pub denied: bool,
    /// The policy version that is deployed now blocked it. Otherwise it was
    /// only audited, or another version blocked it.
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
    /// Remembers `deployed`, whose rules have these names. After a restart
    /// the names are not known at first, and come with a later call.
    pub fn remember(&self, deployed: &Deployed, names: BTreeMap<RuleId, String>) {
        let stamp = (
            deployed.digest.clone(),
            deployed.units.first().map(|u| u.version),
        );
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(front) = known
            .front_mut()
            .filter(|k| k.stamp == stamp && k.version == deployed.policy.version)
        {
            if !names.is_empty() {
                front.names = names;
            }
            return;
        }
        let mut index = CompiledRuleIndex::new();
        for unit in &deployed.units {
            index.index_ci_policy(unit);
        }
        known.push_front(Known {
            ids: deployed.units.iter().map(|u| u.policy_id).collect(),
            stamp,
            files: deployed
                .units
                .iter()
                .filter_map(|u| compile_cip(u).ok())
                .map(|bytes| sha256_lower(&bytes))
                .collect(),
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

    /// Says what the deployed policy decides, or that none is deployed.
    pub fn set_deployed(&self, coverage: Option<Coverage>) {
        *self
            .coverage
            .write()
            .unwrap_or_else(PoisonError::into_inner) = coverage;
    }

    /// Says whether the agent reads the log the OS puts its decisions in.
    pub fn set_collecting(&self, on: bool) {
        self.collecting.store(on, Ordering::Relaxed);
    }

    /// Whether the OS decides, and logs, what `rule` would stop, or for
    /// `None` what no rule allows, for an object of this kind under this
    /// version of the policy. The agent's own observation of the same file
    /// then says nothing new. While another version is deployed, or nobody
    /// reads the OS log, it is the only record there is.
    pub fn os_decides(
        &self,
        version: u64,
        bundle: Option<Sha256Hex>,
        kind: ObjectType,
        rule: Option<RuleId>,
    ) -> bool {
        self.collecting.load(Ordering::Relaxed)
            && self
                .coverage
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .filter(|c| c.version == version && c.bundle == bundle.map(|h| h.to_string()))
                .is_some_and(|c| match rule {
                    Some(rule) => !c.unheld.contains(&rule),
                    None => c.default_deny.contains(&kind),
                })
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
        let mut versions = known.iter().filter(|k| k.ids.contains(&guid));
        let file = event
            .native
            .as_ref()
            .and_then(|n| n.policy_hash.as_ref())
            .map(ToString::to_string);
        let exact = match &file {
            Some(file) => versions.clone().find(|k| k.files.contains(file)),
            // Without the hash only a policy with one known version is certain.
            None => versions
                .clone()
                .next()
                .filter(|first| versions.all(|k| k.files == first.files)),
        };
        let Some(policy) = exact else {
            return self.attribute_any_version(event, &known, guid);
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
        let deployed = known
            .front()
            .is_some_and(|k| (k.version, k.bundle) == (policy.version, policy.bundle));
        drop(known);
        self.note_stopped(event, rule.is_some(), deployed);
        Decider::Palisade
    }

    /// [`Self::attribute`] when it is not known which version of the policy
    /// decided. The event then names the policy, and no version or rule.
    fn attribute_any_version(
        &self,
        event: &mut Event,
        known: &VecDeque<Known>,
        guid: Guid,
    ) -> Decider {
        let Some(policy) = known.iter().find(|k| k.ids.contains(&guid)) else {
            return Decider::Other;
        };
        event.policy = Some(PolicyRef {
            id: Some(policy.policy_id),
            name: Name::new(policy.policy_name.clone()).ok(),
            ..PolicyRef::default()
        });
        self.note_stopped(event, false, false);
        Decider::Palisade
    }

    fn note_stopped(&self, event: &Event, denied: bool, deployed: bool) {
        if !matches!(event.outcome, Outcome::Blocked | Outcome::Audited) {
            return;
        }
        let Some(path) = event
            .file
            .as_ref()
            .and_then(|f| f.path_normalised.as_ref().or(f.path.as_ref()))
        else {
            return;
        };
        let blocked = deployed && event.outcome == Outcome::Blocked;
        let mut waiting = self.stopped.lock().unwrap_or_else(PoisonError::into_inner);
        // A deny and a missing allow are different evidence about a file, and
        // that it was blocked must not be lost behind an earlier audit.
        if let Some(seen) = waiting
            .iter_mut()
            .find(|b| b.path == path.as_str() && b.denied == denied)
        {
            seen.blocked |= blocked;
            return;
        }
        if waiting.len() >= MAX_WAITING {
            waiting.pop_front();
        }
        waiting.push_back(StoppedFile {
            path: path.as_str().to_owned(),
            denied,
            blocked,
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
