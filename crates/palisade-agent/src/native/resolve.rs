//! Finds the files on this device that a rule means ([`FileResolver`]).
//!
//! The inventory knows every program on the device by the hash of its content
//! and by its trusted publisher, so finding candidates reads no file. Only a
//! candidate is opened, to get its certificate chain or to test the rule's
//! other conditions, and the result is kept, across restarts too. One
//! compilation opens a limited number of files; the next goes on with the
//! rest ([`FileResolver::is_complete`]).
//!
//! A rule is tested exactly as the agent's own engine tests it, on facts from
//! the same bridge ([`crate::facts::from_identity`]). A signature therefore
//! counts only if it chains to a root the policy trusts
//! (`settings.file_signing`): a file somebody signed as "Example Ltd" with a
//! certificate of their own never puts that certificate in the native policy.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use palisade_core::path::VolumeMap;
use palisade_fileid::authenticode::KeyAlgorithm;
use palisade_fileid::fsctx::AdminSids;
use palisade_fileid::identity::{FileIdentity, SignatureSummary, Tier, Tiers};
use palisade_policy::condition::CompiledMatch;
use palisade_policy::context::EvaluationContext;
use palisade_policy::facts::{ObjectFacts, PathVariables, SignerFact};
use palisade_policy::model::{ActionKind, CaseSensitivityFamily, Field, Match, Operator};
use palisade_policy::native::ci::translate::{
    FileIdentityRecord, SignatureKeyAlgorithm, parse_flexible_version,
};
use palisade_policy::ops::EvalContext;
use serde::{Deserialize, Serialize};

use crate::inventory::entry::IdentitySummary;
use crate::inventory::files::InventoryFiles;
use crate::native::compile::{FileResolver, MatchedFile, Matches};
use crate::telemetry::eval::FileIdentifier;

/// The most files opened for one compilation. The rest wait for the next.
const MAX_OPENED: usize = 512;
/// The most identities kept.
const MAX_KEPT: usize = 8_192;
/// The most files the OS stopped that are remembered.
const MAX_STOPPED: usize = 512;
/// The most files one rule becomes hashes of.
const MAX_MATCHES: usize = 8_192;

/// The largest RSA key, in bits, the OS takes in a signer rule.
const MAX_SIGNER_BITS: u32 = 4_096;

/// What the native policy can say about the file with identity `id`.
#[must_use]
pub fn record_of(id: &FileIdentity) -> FileIdentityRecord {
    let hashes = id.hashes.computed();
    let image = hashes.and_then(|h| h.authenticode.computed());
    let conformant = image.filter(|a| a.conformant);
    let pe = id.pe.computed();
    let version = id.version();
    let signature = signature_of(id);
    let chain = signature.and_then(|s| s.chain.as_ref());
    let leaf = chain.and_then(|c| c.leaf.as_ref());
    let pca = chain.and_then(|c| c.pca.as_ref());
    let kernel = pe.is_some_and(|p| p.is_kernel_driver);
    FileIdentityRecord {
        path: id.path.clone(),
        flat_sha256: hashes.and_then(|h| h.sha256.clone()),
        authenticode_sha256: conformant.and_then(|a| a.sha256.clone()),
        authenticode_sha1: conformant.and_then(|a| a.sha1.clone()),
        page_sha256: conformant.and_then(|a| a.page_sha256.clone()),
        page_sha1: conformant.and_then(|a| a.page_sha1.clone()),
        is_script_or_non_pe: image.is_none(),
        non_conformant_pe: image.is_some_and(|a| !a.conformant),
        is_kernel_mode: kernel,
        is_user_mode: !kernel,
        key_algorithm: signature.and_then(|s| {
            Some(match s.key_alg.as_ref()? {
                KeyAlgorithm::Rsa => SignatureKeyAlgorithm::Rsa { bits: s.key_bits? },
                KeyAlgorithm::Ec(_) | KeyAlgorithm::EcOther(_) => SignatureKeyAlgorithm::Ecc,
                _ => SignatureKeyAlgorithm::Other,
            })
        }),
        leaf_cn: leaf.and_then(|c| c.subject_cn.clone()),
        leaf_tbs_hash: leaf.and_then(|c| c.tbs_hash.clone()),
        issuer_cn: leaf.and_then(|c| c.issuer_cn.clone()),
        pca_tbs_hash: pca.and_then(|c| c.tbs_hash.clone()),
        original_filename: version.and_then(|v| v.original_file_name.clone()),
        internal_name: version.and_then(|v| v.internal_name.clone()),
        file_description: version.and_then(|v| v.file_description.clone()),
        product_name: version.and_then(|v| v.product_name.clone()),
        file_version: version
            .and_then(|v| v.file_version.as_deref())
            .and_then(parse_flexible_version),
        ..FileIdentityRecord::default()
    }
}

/// The signature the OS checks a program by: its trusted embedded one, or
/// else its first.
fn signature_of(id: &FileIdentity) -> Option<&SignatureSummary> {
    let list = id.signatures.computed()?;
    list.iter().find(|s| s.trusted).or_else(|| list.first())
}

/// The certificate a signer rule for `signature` is anchored to: the highest
/// one in the file, or the signer's own if it stands alone. `None` if the OS
/// has no signer rule for the signature, or nothing vouches for it.
fn signer_root(signature: &SignatureSummary) -> Option<String> {
    let usable = signature.trusted
        && signature.os_ci_compatible
        && matches!(signature.key_alg, Some(KeyAlgorithm::Rsa))
        && signature.key_bits.is_some_and(|b| b <= MAX_SIGNER_BITS);
    let chain = signature.chain.as_ref().filter(|_| usable)?;
    chain
        .pca
        .as_ref()
        .or(chain.leaf.as_ref())
        .and_then(|c| c.tbs_hash.clone())
}

struct Kept {
    record: FileIdentityRecord,
    facts: ObjectFacts,
    /// The facts with the signers inside the file, when it is not known
    /// whether a catalog names more.
    embedded: Option<ObjectFacts>,
    /// The signers a signer rule can name, and what it is anchored to.
    signers: Vec<(SignerFact, String)>,
}

impl Kept {
    fn new(id: &FileIdentity, record: FileIdentityRecord) -> Self {
        let facts = crate::facts::from_identity(id, &VolumeMap::default()).facts;
        let inside = crate::facts::embedded_signers(id);
        let signers = id
            .signatures
            .computed()
            .into_iter()
            .flatten()
            .zip(inside.iter().flatten())
            .filter_map(|(signature, fact)| Some((fact.clone(), signer_root(signature)?)))
            .collect();
        let embedded = inside
            .filter(|_| facts.signers.is_none())
            .map(|signers| with_signers(&facts, signers));
        Self {
            record,
            facts,
            embedded,
            signers,
        }
    }

    /// The file for a rule that `matches` it. A file can carry signatures of
    /// several publishers, and only those the rule means count for it.
    fn matched(&self, matches: impl Fn(&ObjectFacts) -> bool) -> MatchedFile {
        let roots: BTreeSet<_> = self
            .signers
            .iter()
            .filter(|(signer, _)| matches(&with_signers(&self.facts, vec![signer.clone()])))
            .map(|(_, root)| root.clone())
            .collect();
        MatchedFile {
            record: self.record.clone(),
            signer_roots: roots.into_iter().collect(),
        }
    }
}

fn with_signers(facts: &ObjectFacts, signers: Vec<SignerFact>) -> ObjectFacts {
    let mut facts = facts.clone();
    facts.signers = Some(signers);
    facts
}

/// Whether `tree` asks only for signers that are there, never for the absence
/// of one, so that knowing some of a file's signers can decide it.
fn asks_for_presence(tree: &Match, negated: bool) -> bool {
    match tree {
        Match::Criterion(c) => !c.field.is_signer() || (c.operator.is_positive() && !negated),
        Match::All(children) | Match::Any(children) => {
            children.iter().all(|c| asks_for_presence(c, negated))
        }
        Match::Not(child) => asks_for_presence(child, true),
        Match::Ref(_) => false,
    }
}

/// What is known about files, kept across restarts: the inventory may take
/// long to find a file again, and an approved program must not be blocked
/// until it does.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Saved {
    /// Files rules name by content, by that hash. It never changes for a
    /// content, so neither does what is known about it.
    records: BTreeMap<String, FileIdentityRecord>,
    /// Paths of files the OS stopped, which the inventory may not have yet.
    stopped: Vec<String>,
    /// The policy `matches` were found under. Another may trust other roots.
    bundle: Option<String>,
    /// Files each condition tree matched.
    matches: BTreeMap<String, Vec<MatchedFile>>,
}

/// The files a condition tree was tested on, by content, so that the next
/// compilation goes on with the others.
#[derive(Default)]
struct Tested {
    done: BTreeSet<String>,
    /// They could not be read. They are tried again when nothing else waits.
    failed: BTreeSet<String>,
}

/// The size and time of a file, which change when it is written.
type Stamp = (u64, Option<std::time::SystemTime>);

/// Identities already computed, and where they are kept.
#[derive(Default)]
pub struct FileCache {
    path: Option<PathBuf>,
    inner: Mutex<Cached>,
}

#[derive(Default)]
struct Cached {
    saved: Saved,
    changed: bool,
    /// Identities under the current policy, by content.
    open: BTreeMap<String, Arc<Kept>>,
    /// What a stopped file held when it was last read. `None` if it could not
    /// be identified.
    read: BTreeMap<String, (Stamp, Option<String>)>,
    /// What each condition tree was tested on under the current policy.
    tested: BTreeMap<String, Tested>,
}

impl std::fmt::Debug for FileCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileCache")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl FileCache {
    /// The cache kept in the file `path`, which only administrators may
    /// write. One that cannot be read starts empty.
    #[must_use]
    pub fn open(path: PathBuf) -> Self {
        let saved = std::fs::read(&path)
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default();
        Self {
            path: Some(path),
            inner: Mutex::new(Cached {
                saved,
                ..Cached::default()
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Cached> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Forgets what depends on the policy if `bundle` is another one.
    pub fn for_policy(&self, bundle: Option<&str>) {
        let mut c = self.lock();
        if c.saved.bundle.as_deref() != bundle {
            c.saved.bundle = bundle.map(str::to_owned);
            c.saved.matches.clear();
            c.open.clear();
            c.tested.clear();
            c.changed = true;
        }
    }

    /// Notes a file the OS stopped at `path`. Returns whether it is new: a
    /// program that runs all day under an auditing policy is looked at once.
    pub fn saw(&self, path: String) -> bool {
        let mut c = self.lock();
        if c.saved.stopped.contains(&path) {
            // One that could not be read is worth another look.
            let failed = matches!(c.read.get(&path), Some((_, None)));
            if failed {
                c.read.remove(&path);
            }
            return failed;
        }
        if c.saved.stopped.len() >= MAX_STOPPED {
            let oldest = c.saved.stopped.remove(0);
            c.read.remove(&oldest);
        }
        c.saved.stopped.push(path);
        c.changed = true;
        true
    }

    /// Writes what changed.
    pub fn save(&self) {
        let mut c = self.lock();
        let Some(path) = self.path.as_ref().filter(|_| c.changed) else {
            return;
        };
        let result = serde_json::to_vec(&c.saved)
            .map_err(|e| e.to_string())
            .and_then(|raw| {
                crate::native::rollback::atomic_write(path, &raw).map_err(|e| e.to_string())
            });
        match result {
            Ok(()) => c.changed = false,
            Err(error) => tracing::warn!(%error, "cannot save the known files"),
        }
    }
}

/// The files of this device.
pub struct DeviceFiles<'a> {
    inventory: &'a InventoryFiles,
    identifier: &'a dyn FileIdentifier,
    cases: BTreeMap<CaseSensitivityFamily, bool>,
    cache: &'a FileCache,
    work: Mutex<Work>,
    /// Where each content is, read from the inventory once.
    paths: OnceLock<BTreeMap<String, String>>,
    /// The files the OS stopped, read once.
    stopped: OnceLock<Vec<Arc<Kept>>>,
}

/// What this compilation has done so far.
#[derive(Default)]
struct Work {
    opened: usize,
    /// Files were left for the next one.
    more: bool,
}

/// Why a file has no identity.
enum Unread {
    /// This compilation opened enough files.
    Later,
    /// It is gone, or not the file it was, or cannot be read.
    Failed,
}

impl std::fmt::Debug for DeviceFiles<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceFiles").finish_non_exhaustive()
    }
}

impl<'a> DeviceFiles<'a> {
    /// The files `inventory` lists, opened with `identifier` where the
    /// inventory does not say enough.
    #[must_use]
    pub fn new(
        inventory: &'a InventoryFiles,
        identifier: &'a dyn FileIdentifier,
        cases: BTreeMap<CaseSensitivityFamily, bool>,
        cache: &'a FileCache,
    ) -> Self {
        Self {
            inventory,
            identifier,
            cases,
            cache,
            work: Mutex::default(),
            paths: OnceLock::new(),
            stopped: OnceLock::new(),
        }
    }

    fn work(&self) -> std::sync::MutexGuard<'_, Work> {
        self.work.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The file at `path`, whose content should have the hash `expected`.
    fn open(&self, path: &str, expected: Option<&str>) -> Result<Arc<Kept>, Unread> {
        if let Some(kept) = expected.and_then(|h| self.cache.lock().open.get(h).cloned()) {
            return Ok(kept);
        }
        {
            let mut work = self.work();
            if work.opened >= MAX_OPENED {
                work.more = true;
                return Err(Unread::Later);
            }
            work.opened += 1;
        }
        let tiers = [Tier::Classify, Tier::Hash, Tier::Trust, Tier::Deep]
            .into_iter()
            .fold(Tiers::only(Tier::Stat), |t, x| t.union(Tiers::only(x)));
        let id = self
            .identifier
            .identify(path, tiers, &AdminSids::default())
            .ok_or(Unread::Failed)?;
        let record = record_of(&id);
        let sha256 = record
            .flat_sha256
            .as_ref()
            .ok_or(Unread::Failed)?
            .to_ascii_lowercase();
        // The file changed since the inventory read it.
        if expected.is_some_and(|h| h != sha256) {
            return Err(Unread::Failed);
        }
        let kept = Arc::new(Kept::new(&id, record));
        let mut cache = self.cache.lock();
        if cache.open.len() >= MAX_KEPT {
            cache.open.clear();
        }
        cache.open.insert(sha256, Arc::clone(&kept));
        Ok(kept)
    }

    /// Files the OS stopped that are still there. One that did not change is
    /// not read again.
    fn stopped(&self) -> &[Arc<Kept>] {
        self.stopped.get_or_init(|| {
            let paths = self.cache.lock().saved.stopped.clone();
            let mut out = Vec::new();
            for path in paths {
                let Ok(meta) = std::fs::metadata(&path) else {
                    continue;
                };
                let stamp = (meta.len(), meta.modified().ok());
                let known = self
                    .cache
                    .lock()
                    .read
                    .get(&path)
                    .filter(|(s, _)| *s == stamp)
                    .map(|(_, sha256)| sha256.clone());
                if known == Some(None) {
                    continue;
                }
                let read = match self.open(&path, known.flatten().as_deref()) {
                    Ok(kept) => {
                        let sha256 = kept.record.flat_sha256.as_ref();
                        let sha256 = sha256.map(|h| h.to_ascii_lowercase());
                        out.push(kept);
                        sha256
                    }
                    Err(Unread::Failed) => None,
                    Err(Unread::Later) => break,
                };
                self.cache.lock().read.insert(path, (stamp, read));
            }
            out
        })
    }

    /// The inventory's files that `hint` says may match and that the tree
    /// `key` was not tested on yet, as far as this compilation gets.
    fn untested(&self, key: &str, hint: &Hint) -> Vec<Arc<Kept>> {
        let mut out = Vec::new();
        for again in [false, true] {
            // One more than fits, to learn that there are more. Files that
            // failed before are no reason for another round.
            let left = MAX_OPENED.saturating_sub(self.work().opened);
            let most = if again { left } else { left + 1 };
            let candidates = {
                let cache = self.cache.lock();
                let tested = cache.tested.get(key);
                self.inventory.candidates(most, |s| {
                    let Some(sha256) = s.sha256.as_deref().map(str::to_ascii_lowercase) else {
                        return false;
                    };
                    let failed = tested.is_some_and(|t| t.failed.contains(&sha256));
                    let done = tested.is_some_and(|t| t.done.contains(&sha256));
                    failed == again && !done && hint.may_match(s)
                })
            };
            for (path, sha256) in candidates {
                let opened = self.open(&path, Some(&sha256));
                let mut cache = self.cache.lock();
                let tested = cache.tested.entry(key.to_owned()).or_default();
                match opened {
                    Ok(kept) => {
                        tested.failed.remove(&sha256);
                        tested.done.insert(sha256);
                        out.push(kept);
                    }
                    Err(Unread::Failed) => {
                        tested.failed.insert(sha256);
                    }
                    Err(Unread::Later) => break,
                }
            }
        }
        out
    }
}

impl FileResolver for DeviceFiles<'_> {
    fn by_content(&self, sha256: &str) -> Option<FileIdentityRecord> {
        if let Some(record) = self.cache.lock().saved.records.get(sha256) {
            return Some(record.clone());
        }
        let paths = self.paths.get_or_init(|| self.inventory.content_paths());
        let kept = paths
            .get(sha256)
            .and_then(|path| self.open(path, Some(sha256)).ok())
            .or_else(|| {
                let found = |k: &&Arc<Kept>| {
                    let content = k.record.flat_sha256.as_deref();
                    content.is_some_and(|h| h.eq_ignore_ascii_case(sha256))
                };
                self.stopped().iter().find(found).cloned()
            })?;
        let mut cache = self.cache.lock();
        if cache.saved.records.len() >= MAX_KEPT {
            cache.saved.records.clear();
        }
        cache
            .saved
            .records
            .insert(sha256.to_owned(), kept.record.clone());
        cache.changed = true;
        Some(kept.record.clone())
    }

    fn matching(&self, action: ActionKind, tree: &Match) -> Matches {
        let Ok(compiled) = CompiledMatch::compile_with_case_defaults(tree, &self.cases) else {
            return Matches::default();
        };
        let Some(hint) = Hint::of(tree) else {
            return Matches::default();
        };
        let variables = PathVariables::default();
        let context = EvaluationContext::default();
        let eval = EvalContext {
            action,
            variables: &variables,
            context: &context,
        };
        let matches = |facts: &ObjectFacts| compiled.eval(facts, &eval).matches();
        let presence = asks_for_presence(tree, false);
        let key = format!(
            "{action:?} {}",
            serde_json::to_string(tree).unwrap_or_default()
        );
        // What the OS stopped first: someone is waiting for it.
        let mut files = self.stopped().to_vec();
        files.extend(self.untested(&key, &hint));
        let found = files.iter().filter(|k| {
            let embedded = k.embedded.as_ref().filter(|_| presence);
            matches(embedded.unwrap_or(&k.facts))
        });

        // A file matched before still counts when it is gone: the rule means
        // every file like it, and the next one may be on its way.
        let mut cache = self.cache.lock();
        let known = cache.saved.matches.entry(key).or_default();
        let before = known.len();
        let mut contents: BTreeSet<_> =
            known.iter().map(|k| k.record.flat_sha256.clone()).collect();
        let mut capped = false;
        for file in found {
            if contents.contains(&file.record.flat_sha256) {
                continue;
            }
            if known.len() >= MAX_MATCHES {
                capped = true;
                break;
            }
            contents.insert(file.record.flat_sha256.clone());
            known.push(file.matched(matches));
        }
        let files = known.clone();
        cache.changed |= files.len() != before;
        Matches { files, capped }
    }

    fn is_complete(&self) -> bool {
        !self.work().more
    }
}

/// A condition the inventory's summary can test, to skip files that cannot
/// match without opening them.
struct Hint {
    field: Field,
    values: Vec<String>,
}

impl Hint {
    /// `None` if `tree` has no such condition: every file would have to be
    /// opened.
    fn of(tree: &Match) -> Option<Self> {
        match tree {
            Match::Criterion(c)
                if c.operator == Operator::Equals
                    && matches!(
                        c.field,
                        Field::SignerPublisher
                            | Field::MetaProductName
                            | Field::MetaOriginalFilename
                            | Field::HashAuthenticodeSha256
                    ) =>
            {
                Some(Self {
                    field: c.field,
                    values: c.values.clone(),
                })
            }
            Match::All(children) => children.iter().find_map(Self::of),
            _ => None,
        }
    }

    fn may_match(&self, s: &IdentitySummary) -> bool {
        if self.field == Field::SignerPublisher {
            // A file can carry signatures of several publishers.
            return s.signer.iter().chain(&s.publishers).any(|p| self.has(p));
        }
        let fact = match self.field {
            Field::MetaProductName => &s.product,
            Field::MetaOriginalFilename => &s.original_name,
            _ => &s.authenticode_sha256,
        };
        fact.as_deref().is_some_and(|f| self.has(f))
    }

    /// Folded more loosely than the engine does, which only means a file is
    /// opened to find that it does not match.
    fn has(&self, fact: &str) -> bool {
        let fact = fact.to_lowercase();
        self.values.iter().any(|v| v.to_lowercase() == fact)
    }
}

#[cfg(test)]
mod tests;
