//! Finds the files on this device that a rule means ([`FileResolver`]).
//!
//! The inventory knows every program on the device by the hash of its content
//! and by its trusted publisher, so finding candidates reads no file. Only a
//! candidate is opened, to get its certificate chain or to test the rule's
//! other conditions, and the result is kept, across restarts too.
//!
//! A rule is tested exactly as the agent's own engine tests it, on facts from
//! the same bridge ([`crate::facts::from_identity`]). A signature therefore
//! counts only if it chains to a root the policy trusts
//! (`settings.file_signing`): a file somebody signed as "Example Ltd" with a
//! certificate of their own never puts that certificate in the native policy.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use palisade_core::path::VolumeMap;
use palisade_fileid::authenticode::KeyAlgorithm;
use palisade_fileid::fsctx::AdminSids;
use palisade_fileid::identity::{FileIdentity, SignatureSummary, Tier, Tiers};
use palisade_policy::condition::CompiledMatch;
use palisade_policy::context::EvaluationContext;
use palisade_policy::facts::{ObjectFacts, PathVariables};
use palisade_policy::model::{ActionKind, CaseSensitivityFamily, Field, Match, Operator};
use palisade_policy::native::ci::translate::{
    FileIdentityRecord, SignatureKeyAlgorithm, parse_flexible_version,
};
use palisade_policy::ops::EvalContext;
use serde::{Deserialize, Serialize};

use crate::inventory::entry::IdentitySummary;
use crate::inventory::files::InventoryFiles;
use crate::native::compile::{FileResolver, MatchedFile};
use crate::telemetry::eval::FileIdentifier;

/// The most files opened for one compilation. The rest wait for the next.
const MAX_OPENED: usize = 512;
/// The most identities kept.
const MAX_KEPT: usize = 8_192;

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

/// The certificate a signer rule for the file is anchored to: the highest one
/// in the file, or the signer's own if it stands alone. `None` if the OS has
/// no signer rule for the signature, or nothing vouches for it.
fn signer_root(id: &FileIdentity, record: &FileIdentityRecord) -> Option<String> {
    let signature = signature_of(id).filter(|s| s.trusted && s.os_ci_compatible)?;
    let usable = matches!(
        record.key_algorithm,
        Some(SignatureKeyAlgorithm::Rsa { bits }) if bits <= MAX_SIGNER_BITS
    );
    let chain = signature.chain.as_ref().filter(|_| usable)?;
    chain
        .pca
        .as_ref()
        .or(chain.leaf.as_ref())
        .and_then(|c| c.tbs_hash.clone())
}

struct Kept {
    record: FileIdentityRecord,
    root: Option<String>,
    facts: ObjectFacts,
    /// The facts with the signers inside the file, when it is not known
    /// whether a catalog names more.
    embedded: Option<ObjectFacts>,
}

impl Kept {
    fn new(id: &FileIdentity, record: FileIdentityRecord) -> Self {
        let facts = crate::facts::from_identity(id, &VolumeMap::default()).facts;
        let embedded = facts
            .signers
            .is_none()
            .then(|| crate::facts::embedded_signers(id))
            .flatten()
            .map(|signers| {
                let mut facts = facts.clone();
                facts.signers = Some(signers);
                facts
            });
        Self {
            root: signer_root(id, &record),
            record,
            facts,
            embedded,
        }
    }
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
    /// What a stopped file held when it was last read.
    read: BTreeMap<String, (Stamp, String)>,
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
            c.changed = true;
        }
    }

    /// Notes a file the OS stopped at `path`. Returns whether it is new: a
    /// program that runs all day under an auditing policy is looked at once.
    pub fn saw(&self, path: String) -> bool {
        let mut c = self.lock();
        if c.saved.stopped.contains(&path) {
            return false;
        }
        if c.saved.stopped.len() >= MAX_OPENED {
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
    opened: Mutex<usize>,
    /// Where each content is, read from the inventory once.
    paths: OnceLock<BTreeMap<String, String>>,
    /// The files the OS stopped, read once.
    stopped: OnceLock<Vec<Arc<Kept>>>,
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
            opened: Mutex::new(0),
            paths: OnceLock::new(),
            stopped: OnceLock::new(),
        }
    }

    /// The file at `path`, whose content should have the hash `expected`.
    fn open(&self, path: &str, expected: Option<&str>) -> Option<Arc<Kept>> {
        if let Some(kept) = expected.and_then(|h| self.cache.lock().open.get(h).cloned()) {
            return Some(kept);
        }
        {
            let mut opened = self.opened.lock().unwrap_or_else(PoisonError::into_inner);
            if *opened >= MAX_OPENED {
                return None;
            }
            *opened += 1;
        }
        let tiers = [Tier::Classify, Tier::Hash, Tier::Trust, Tier::Deep]
            .into_iter()
            .fold(Tiers::only(Tier::Stat), |t, x| t.union(Tiers::only(x)));
        let id = self
            .identifier
            .identify(path, tiers, &AdminSids::default())?;
        let record = record_of(&id);
        let sha256 = record.flat_sha256.as_ref()?.to_ascii_lowercase();
        // The file changed since the inventory read it.
        if expected.is_some_and(|h| h != sha256) {
            return None;
        }
        let kept = Arc::new(Kept::new(&id, record));
        let mut cache = self.cache.lock();
        if cache.open.len() >= MAX_KEPT {
            cache.open.clear();
        }
        cache.open.insert(sha256, Arc::clone(&kept));
        Some(kept)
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
                let Some(kept) = self.open(&path, known.as_deref()) else {
                    continue;
                };
                if let Some(sha256) = &kept.record.flat_sha256 {
                    let entry = (stamp, sha256.to_ascii_lowercase());
                    self.cache.lock().read.insert(path, entry);
                }
                out.push(kept);
            }
            out
        })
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
            .and_then(|path| self.open(path, Some(sha256)))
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

    fn matching(&self, action: ActionKind, tree: &Match) -> Vec<MatchedFile> {
        let Ok(compiled) = CompiledMatch::compile_with_case_defaults(tree, &self.cases) else {
            return Vec::new();
        };
        let Some(hint) = Hint::of(tree) else {
            return Vec::new();
        };
        let variables = PathVariables::default();
        let context = EvaluationContext::default();
        let eval = EvalContext {
            action,
            variables: &variables,
            context: &context,
        };
        let presence = asks_for_presence(tree, false);
        let matches = |k: &Kept| {
            let embedded = k.embedded.as_ref().filter(|_| presence);
            compiled.eval(embedded.unwrap_or(&k.facts), &eval).matches()
        };
        let candidates = self.inventory.candidates(MAX_OPENED, |s| hint.may_match(s));
        // Collected before the cache is locked, since opening a file locks it.
        let found: Vec<_> = candidates
            .into_iter()
            .filter_map(|(path, sha256)| self.open(&path, Some(&sha256)))
            .chain(self.stopped().iter().cloned())
            .filter(|k| matches(k))
            .map(|k| MatchedFile {
                record: k.record.clone(),
                signer_root: k.root.clone(),
            })
            .collect();

        // A file matched before still counts when it is gone: the rule means
        // every file like it, and the next one may be on its way.
        let key = format!(
            "{action:?} {}",
            serde_json::to_string(tree).unwrap_or_default()
        );
        let mut cache = self.cache.lock();
        let known = cache.saved.matches.entry(key).or_default();
        let before = known.len();
        for file in found {
            let new = !known
                .iter()
                .any(|k| k.record.flat_sha256 == file.record.flat_sha256);
            if new && known.len() < MAX_OPENED {
                known.push(file);
            }
        }
        let out = known.clone();
        cache.changed |= out.len() != before;
        out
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
        let fact = match self.field {
            Field::SignerPublisher => &s.signer,
            Field::MetaProductName => &s.product,
            Field::MetaOriginalFilename => &s.original_name,
            _ => &s.authenticode_sha256,
        };
        // Folded more loosely than the engine does, which only means a file
        // is opened to find that it does not match.
        fact.as_deref().is_some_and(|f| {
            let f = f.to_lowercase();
            self.values.iter().any(|v| v.to_lowercase() == f)
        })
    }
}

#[cfg(test)]
mod tests;
