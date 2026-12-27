//! Cached descriptor writability evaluation, streaming ancestor assessment, and directory enumeration (#54).

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap, VecDeque};

use sha2::{Digest as _, Sha256};

use super::acl::{
    Ancestor, EvaluationOptions, ObjectKind, ObjectWritability, Principal, SecurityDescriptor,
    Writability, WriteRights, evaluate,
};

/// Default maximum cached descriptor results.
pub const DEFAULT_CACHE_ENTRIES: usize = 4096;

/// SHA-256 of self-relative security descriptor bytes used as cache key.
pub type DescriptorHash = [u8; 32];

/// Computes the [`DescriptorHash`] of self-relative security descriptor bytes.
#[must_use]
pub fn descriptor_hash(bytes: &[u8]) -> DescriptorHash {
    Sha256::digest(bytes).into()
}

/// Parsed security descriptor together with its raw self-relative bytes and hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadDescriptor {
    /// Parsed descriptor.
    pub descriptor: SecurityDescriptor,
    /// SHA-256 of `bytes`.
    pub hash: DescriptorHash,
    /// Raw self-relative bytes for optional OS access checks.
    pub bytes: Vec<u8>,
}

impl ReadDescriptor {
    /// Parses self-relative descriptor bytes; returns `None` if malformed.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let descriptor = SecurityDescriptor::from_self_relative(bytes).ok()?;
        Some(Self {
            descriptor,
            hash: descriptor_hash(bytes),
            bytes: bytes.to_vec(),
        })
    }
}

/// Optional OS access-check hook returning granted write rights for the synthetic standard user.
pub type OsAccessCheck = fn(&[u8], ObjectKind, &EvaluationOptions) -> Option<WriteRights>;

/// FIFO-bounded cache of [`ObjectWritability`] keyed by `(DescriptorHash, ObjectKind)`.
#[derive(Debug, Clone)]
pub struct WritabilityCache {
    entries: HashMap<(DescriptorHash, ObjectKind), ObjectWritability>,
    order: VecDeque<(DescriptorHash, ObjectKind)>,
    max_entries: usize,
    options: Option<EvaluationOptions>,
    os_check: Option<OsAccessCheck>,
    hits: u64,
    misses: u64,
}

impl Default for WritabilityCache {
    fn default() -> Self {
        Self::new(DEFAULT_CACHE_ENTRIES)
    }
}

impl WritabilityCache {
    /// Creates an empty cache holding at most `max_entries` results (minimum 1).
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
            options: None,
            os_check: None,
            hits: 0,
            misses: 0,
        }
    }

    /// Sets or clears the optional OS access check; changing it clears cached entries.
    pub fn set_os_check(&mut self, check: Option<OsAccessCheck>) {
        if self.os_check.map(|f| f as usize) != check.map(|f| f as usize) {
            self.clear();
            self.os_check = check;
        }
    }

    /// Returns whether an OS access check is configured.
    #[must_use]
    pub const fn has_os_check(&self) -> bool {
        self.os_check.is_some()
    }

    /// Evaluates `sd` for `kind` (merging any OS check), using the cache when possible.
    pub fn evaluate(
        &mut self,
        sd: &ReadDescriptor,
        kind: ObjectKind,
        options: &EvaluationOptions,
    ) -> ObjectWritability {
        if self.options.as_ref() != Some(options) {
            self.clear();
            self.options = Some(options.clone());
        }
        let key = (sd.hash, kind);
        if let Some(w) = self.entries.get(&key) {
            self.hits = self.hits.saturating_add(1);
            return w.clone();
        }
        self.misses = self.misses.saturating_add(1);
        let mut w = evaluate(&sd.descriptor, kind, options);
        if let Some(check) = self.os_check {
            w.merge_os_check(check(&sd.bytes, kind, options));
        }
        if self.entries.len() >= self.max_entries
            && let Some(old) = self.order.pop_front()
        {
            self.entries.remove(&old);
        }
        self.entries.insert(key, w.clone());
        self.order.push_back(key);
        w
    }

    /// Evicts all entries matching `hash`.
    pub fn evict(&mut self, hash: &DescriptorHash) {
        self.entries.retain(|(h, _), _| h != hash);
        self.order.retain(|(h, _)| h != hash);
    }

    /// Removes all cached entries.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    /// Number of cached entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns `(hits, misses)`.
    #[must_use]
    pub const fn stats(&self) -> (u64, u64) {
        (self.hits, self.misses)
    }

    fn result(
        &mut self,
        sd: Option<&ReadDescriptor>,
        kind: ObjectKind,
        options: &EvaluationOptions,
    ) -> ObjectWritability {
        match sd {
            Some(sd) => self.evaluate(sd, kind, options),
            None => ObjectWritability::unreadable(kind),
        }
    }
}

/// Options controlling [`assess_ancestors`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AssessOptions {
    /// Stop walking ancestors after encountering the first user-writable folder.
    pub stop_at_first_writable: bool,
}

/// One ancestor directory paired with its optionally read descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AncestorRead {
    /// Ancestor directory path.
    pub path: String,
    /// Descriptor if readable (`None` counts as writable).
    pub descriptor: Option<ReadDescriptor>,
}

impl From<AncestorRead> for Ancestor {
    fn from(a: AncestorRead) -> Self {
        Self {
            path: a.path,
            descriptor: a.descriptor.map(|d| d.descriptor),
        }
    }
}

/// Streaming equivalent of [`super::acl::assess_path`] backed by `cache`.
pub fn assess_ancestors<I>(
    target: Option<&ReadDescriptor>,
    kind: ObjectKind,
    ancestors: I,
    options: &EvaluationOptions,
    assess: AssessOptions,
    cache: &mut WritabilityCache,
) -> Writability
where
    I: IntoIterator<Item = AncestorRead>,
{
    let target_w = cache.result(target, kind, options);
    let mut ancestor_w = Vec::new();
    let mut first_user_writable_ancestor = None;
    for (depth, a) in ancestors.into_iter().enumerate() {
        let w = cache.result(a.descriptor.as_ref(), kind.above(depth), options);
        let writable = w.user_writable();
        ancestor_w.push(w);
        if writable && first_user_writable_ancestor.is_none() {
            first_user_writable_ancestor = Some(a.path);
            if assess.stop_at_first_writable {
                break;
            }
        }
    }
    let change_perms_by_non_admin = std::iter::once(&target_w)
        .chain(&ancestor_w)
        .any(|w| w.rights.intersects(WriteRights::CHANGE_PERMISSIONS));
    let principals_with_write: Vec<Principal> = std::iter::once(&target_w)
        .chain(&ancestor_w)
        .flat_map(|w| w.principals.iter().map(|p| p.principal))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    Writability {
        file_user_writable: target_w.user_writable(),
        owner_trust_blockers: target_w
            .rights
            .intersection(WriteRights::OWNER_TRUST_BLOCKING),
        target: target_w,
        ancestors: ancestor_w,
        first_user_writable_ancestor,
        change_perms_by_non_admin,
        principals_with_write,
    }
}

/// Subdirectory listing returned by [`DirectorySource::subdirectories`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listing {
    /// Full paths of non-reparse child directories.
    pub dirs: Vec<String>,
    /// True if enumeration finished without errors or skipped unreadable entries.
    pub complete: bool,
}

/// Abstract directory tree reader for [`enumerate_user_writable_dirs`].
pub trait DirectorySource {
    /// Fatal error type that aborts enumeration.
    type Error;

    /// Reads the descriptor of `path` (`Ok(None)` if unreadable; `Err` aborts).
    fn descriptor(&mut self, path: &str) -> Result<Option<ReadDescriptor>, Self::Error>;
    /// Lists non-reparse child directories of `path`.
    fn subdirectories(&mut self, path: &str) -> Result<Listing, Self::Error>;

    /// Whether `path` itself is a reparse point (junction, symbolic link or
    /// mount point): `Some(true)` or `Some(false)` when known, `None` when it
    /// cannot be determined. A descriptor read through a reparse point
    /// describes the link, not its destination, so callers that need the
    /// destination's permissions must not trust it. The default is `None`
    /// (unknown), so a source that cannot tell fails closed.
    ///
    /// # Errors
    /// Returns a fatal error that aborts the caller.
    fn is_reparse_point(&mut self, path: &str) -> Result<Option<bool>, Self::Error> {
        let _ = path;
        Ok(None)
    }
}

/// Traversal bounds for [`enumerate_user_writable_dirs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnumerateOptions {
    /// Maximum depth below each root (root is 0).
    pub max_depth: usize,
    /// Maximum total directories inspected.
    pub max_dirs: usize,
    /// Skip descending into directories already found writable.
    pub prune_writable: bool,
}

impl Default for EnumerateOptions {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_dirs: 100_000,
            prune_writable: true,
        }
    }
}

/// One directory writable by the configured standard-user principal set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WritableDir {
    /// Directory path.
    pub path: String,
    /// Write rights held by the principal set.
    pub rights: WriteRights,
    /// Uncertain subset of `rights`.
    pub uncertain: WriteRights,
    /// True if the descriptor was unreadable (fail-closed).
    pub unreadable: bool,
}

/// Result of [`enumerate_user_writable_dirs`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WritableDirs {
    /// Writable directories in breadth-first discovery order.
    pub dirs: Vec<WritableDir>,
    /// Total directories visited.
    pub visited: usize,
    /// True if bounds or incomplete listings prevented a full walk.
    pub truncated: bool,
    /// Directories whose children could not be listed completely.
    pub incomplete: Vec<String>,
}

/// Breadth-first scan under `roots` for directories writable by `options.standard_user`.
pub fn enumerate_user_writable_dirs<S: DirectorySource>(
    roots: &[String],
    source: &mut S,
    options: &EvaluationOptions,
    bounds: &EnumerateOptions,
    cache: &mut WritabilityCache,
) -> Result<WritableDirs, S::Error> {
    let mut out = WritableDirs::default();
    let mut queue: VecDeque<(String, usize)> = roots.iter().map(|r| (r.clone(), 0)).collect();
    while let Some((path, depth)) = queue.pop_front() {
        if out.visited >= bounds.max_dirs {
            out.truncated = true;
            break;
        }
        out.visited += 1;
        let reparse = source.is_reparse_point(&path)?;
        let sd = if reparse == Some(false) {
            source.descriptor(&path)?
        } else {
            None
        };
        let w = cache.result(sd.as_ref(), ObjectKind::Directory, options);
        if !w.standard_user.is_empty() {
            out.dirs.push(WritableDir {
                path: path.clone(),
                rights: w.standard_user,
                uncertain: w.standard_user_uncertain,
                unreadable: w.unreadable,
            });
            if bounds.prune_writable {
                continue;
            }
        }
        if reparse != Some(false) {
            out.truncated = true;
            out.incomplete.push(path);
            continue;
        }
        let listing = source.subdirectories(&path)?;
        if !listing.complete {
            out.truncated = true;
            out.incomplete.push(path.clone());
        }
        if depth >= bounds.max_depth {
            if !listing.dirs.is_empty() {
                out.truncated = true;
            }
            continue;
        }
        for child in listing.dirs {
            queue.push_back((child, depth + 1));
        }
    }
    if !queue.is_empty() {
        out.truncated = true;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsctx::acl::{Ace, OsCheck, Principal, assess_path, mask};
    use crate::fsctx::sid::well_known as wk;

    const RX: u32 = 0x0012_00A9;
    const MODIFY: u32 = 0x0013_01BF;

    fn read(sd: &SecurityDescriptor) -> ReadDescriptor {
        ReadDescriptor::parse(&sd.to_self_relative().unwrap()).unwrap()
    }
    fn locked() -> SecurityDescriptor {
        SecurityDescriptor::new(
            Some(wk::ADMINISTRATORS),
            Some(vec![
                Ace::allow(wk::ADMINISTRATORS, mask::FILE_ALL_ACCESS),
                Ace::allow(wk::USERS, RX),
            ]),
        )
    }
    fn open() -> SecurityDescriptor {
        SecurityDescriptor::new(
            Some(wk::ADMINISTRATORS),
            Some(vec![Ace::allow(wk::USERS, MODIFY)]),
        )
    }
    fn os_write(_: &[u8], _: ObjectKind, _: &EvaluationOptions) -> Option<WriteRights> {
        Some(WriteRights::WRITE_DATA)
    }
    fn os_none(_: &[u8], _: ObjectKind, _: &EvaluationOptions) -> Option<WriteRights> {
        Some(WriteRights::NONE)
    }
    fn os_fail(_: &[u8], _: ObjectKind, _: &EvaluationOptions) -> Option<WriteRights> {
        None
    }

    #[test]
    fn os_check_merging_and_cache_lifecycle() {
        let opts = EvaluationOptions::default();
        let mut cache = WritabilityCache::default();
        assert!(!cache.has_os_check());

        cache.set_os_check(Some(os_write));
        assert!(cache.has_os_check());
        let w = cache.evaluate(&read(&locked()), ObjectKind::Directory, &opts);
        assert!(
            w.user_writable()
                && w.standard_user == WriteRights::WRITE_DATA
                && w.uncertain.is_empty()
        );
        assert_eq!(
            w.os_check,
            OsCheck::Ran {
                granted: WriteRights::WRITE_DATA,
                missed: WriteRights::WRITE_DATA
            }
        );
        assert_eq!(w.principals.last().unwrap().principal, Principal::Unknown);

        cache.set_os_check(Some(os_none));
        let portable = evaluate(&open(), ObjectKind::Directory, &opts);
        let w = cache.evaluate(&read(&open()), ObjectKind::Directory, &opts);
        assert_eq!(
            (w.rights, w.standard_user),
            (portable.rights, portable.standard_user)
        );
        assert_eq!(
            w.os_check,
            OsCheck::Ran {
                granted: WriteRights::NONE,
                missed: WriteRights::NONE
            }
        );

        cache.set_os_check(Some(os_fail));
        let w = cache.evaluate(&read(&locked()), ObjectKind::Directory, &opts);
        assert!(!w.user_writable() && w.os_check == OsCheck::Unavailable);

        cache.set_os_check(None);
        let d = read(&locked());
        assert_eq!(
            cache.evaluate(&d, ObjectKind::Directory, &opts).os_check,
            OsCheck::NotRun
        );
        assert_eq!(cache.len(), 1);
        cache.set_os_check(None);
        assert_eq!(cache.len(), 1);
        cache.set_os_check(Some(os_write));
        assert!(cache.is_empty());
        assert!(
            cache
                .evaluate(&d, ObjectKind::Directory, &opts)
                .user_writable()
        );
        cache.set_os_check(Some(os_write));
        assert_eq!(cache.len(), 1);

        let sd = SecurityDescriptor::new(None, Some(vec![Ace::allow(wk::USERS, RX)]));
        let mut w = evaluate(&sd, ObjectKind::File, &opts);
        let unknowns = |w: &ObjectWritability| {
            w.principals
                .iter()
                .filter(|p| p.principal == Principal::Unknown)
                .count()
        };
        assert_eq!(unknowns(&w), 1);
        w.merge_os_check(Some(
            WriteRights::WRITE_DATA.union(WriteRights::DELETE_CHILD),
        ));
        assert_eq!(unknowns(&w), 1);
        let p = w
            .principals
            .iter()
            .find(|p| p.principal == Principal::Unknown)
            .unwrap();
        assert!(
            p.rights.contains(WriteRights::WRITE_DATA)
                && !p.uncertain.contains(WriteRights::WRITE_DATA)
        );
        assert_eq!(
            w.os_check,
            OsCheck::Ran {
                granted: WriteRights::WRITE_DATA,
                missed: WriteRights::WRITE_DATA
            }
        );

        let mut cache = WritabilityCache::default();
        let (a, b) = (read(&locked()), read(&locked()));
        assert_eq!(a.hash, b.hash);
        assert_eq!(
            cache.evaluate(&a, ObjectKind::Directory, &opts),
            cache.evaluate(&b, ObjectKind::Directory, &opts)
        );
        assert_eq!(cache.stats(), (1, 1));
        cache.evaluate(&a, ObjectKind::File, &opts);
        assert_eq!(cache.len(), 2);
        cache.evict(&a.hash);
        assert!(cache.is_empty());
        cache.evaluate(&a, ObjectKind::File, &opts);
        cache.evaluate(
            &a,
            ObjectKind::File,
            &EvaluationOptions {
                admins: crate::fsctx::acl::AdminSids::os_documented(),
                ..EvaluationOptions::default()
            },
        );
        assert_eq!(cache.len(), 1);
        let mut small = WritabilityCache::new(1);
        small.evaluate(&a, ObjectKind::File, &opts);
        small.evaluate(&read(&open()), ObjectKind::File, &opts);
        assert_eq!(small.len(), 1);
        assert!(ReadDescriptor::parse(b"junk").is_none());
    }

    struct Tree(
        Vec<(&'static str, Option<SecurityDescriptor>)>,
        Vec<&'static str>,
    );
    impl DirectorySource for Tree {
        type Error = ();
        fn is_reparse_point(&mut self, _path: &str) -> Result<Option<bool>, ()> {
            Ok(Some(false))
        }
        fn descriptor(&mut self, path: &str) -> Result<Option<ReadDescriptor>, ()> {
            Ok(self
                .0
                .iter()
                .find(|(p, _)| *p == path)
                .and_then(|(_, sd)| sd.as_ref().map(read)))
        }
        fn subdirectories(&mut self, path: &str) -> Result<Listing, ()> {
            if self.1.contains(&path) {
                return Ok(Listing::default());
            }
            let prefix = format!("{path}\\");
            let dirs = self
                .0
                .iter()
                .filter(|(p, _)| {
                    p.strip_prefix(&prefix)
                        .is_some_and(|r| !r.is_empty() && !r.contains('\\'))
                })
                .map(|(p, _)| (*p).to_owned())
                .collect();
            Ok(Listing {
                dirs,
                complete: true,
            })
        }
    }

    fn tree() -> Tree {
        Tree(
            vec![
                ("C:\\PF", Some(locked())),
                ("C:\\PF\\App", Some(locked())),
                ("C:\\PF\\App\\logs", Some(open())),
                ("C:\\PF\\App\\logs\\old", Some(locked())),
                ("C:\\PF\\Other", None),
                ("C:\\PF\\Safe", Some(locked())),
            ],
            Vec::new(),
        )
    }

    #[test]
    fn streaming_assessment_and_directory_enumeration() {
        let opts = EvaluationOptions::default();
        let chain = [
            ("C:\\a\\b", Some(locked())),
            ("C:\\a", Some(open())),
            ("C:\\", None),
        ];
        let ancestors: Vec<Ancestor> = chain
            .iter()
            .map(|(p, sd)| Ancestor {
                path: (*p).to_owned(),
                descriptor: sd.clone(),
            })
            .collect();
        let target = locked();
        let expected = assess_path(Some(&target), ObjectKind::File, &ancestors, &opts);
        let mut cache = WritabilityCache::default();
        let got = assess_ancestors(
            Some(&read(&target)),
            ObjectKind::File,
            chain.iter().map(|(p, sd)| AncestorRead {
                path: (*p).to_owned(),
                descriptor: sd.as_ref().map(read),
            }),
            &opts,
            AssessOptions::default(),
            &mut cache,
        );
        assert_eq!(got, expected);
        assert_eq!(got.first_user_writable_ancestor.as_deref(), Some("C:\\a"));

        let mut read_count = 0;
        let early = assess_ancestors(
            Some(&read(&target)),
            ObjectKind::File,
            chain.iter().map(|(p, sd)| {
                read_count += 1;
                AncestorRead {
                    path: (*p).to_owned(),
                    descriptor: sd.as_ref().map(read),
                }
            }),
            &opts,
            AssessOptions {
                stop_at_first_writable: true,
            },
            &mut cache,
        );
        assert_eq!(
            (
                read_count,
                early.ancestors.len(),
                early.path_user_writable()
            ),
            (2, 2, true)
        );

        let mut cache = WritabilityCache::default();
        let r = enumerate_user_writable_dirs(
            &["C:\\PF".to_owned()],
            &mut tree(),
            &opts,
            &EnumerateOptions::default(),
            &mut cache,
        )
        .unwrap();
        assert_eq!(
            r.dirs.iter().map(|d| d.path.as_str()).collect::<Vec<_>>(),
            ["C:\\PF\\Other", "C:\\PF\\App\\logs"]
        );
        assert!(r.dirs[0].unreadable && r.dirs[1].rights.contains(WriteRights::WRITE_DATA));
        assert_eq!((r.visited, r.truncated, cache.stats().1), (5, false, 2));

        let r = enumerate_user_writable_dirs(
            &["C:\\PF".to_owned()],
            &mut tree(),
            &opts,
            &EnumerateOptions {
                prune_writable: false,
                ..EnumerateOptions::default()
            },
            &mut cache,
        )
        .unwrap();
        assert_eq!((r.visited, r.dirs.len()), (6, 2));

        let mut t = tree();
        t.1.push("C:\\PF\\App");
        let r = enumerate_user_writable_dirs(
            &["C:\\PF".to_owned()],
            &mut t,
            &opts,
            &EnumerateOptions::default(),
            &mut cache,
        )
        .unwrap();
        assert!(
            r.truncated
                && r.incomplete == ["C:\\PF\\App"]
                && r.dirs.iter().all(|d| d.path != "C:\\PF\\App\\logs")
        );

        let r = enumerate_user_writable_dirs(
            &["C:\\PF".to_owned()],
            &mut tree(),
            &opts,
            &EnumerateOptions {
                max_dirs: 2,
                ..EnumerateOptions::default()
            },
            &mut cache,
        )
        .unwrap();
        assert_eq!((r.visited, r.truncated), (2, true));
        let r = enumerate_user_writable_dirs(
            &["C:\\PF".to_owned()],
            &mut tree(),
            &opts,
            &EnumerateOptions {
                max_depth: 0,
                ..EnumerateOptions::default()
            },
            &mut cache,
        )
        .unwrap();
        assert_eq!((r.visited, r.truncated), (1, true));
    }

    #[test]
    fn reparse_point_and_unknown_reparse_sources_fail_closed() {
        let opts = EvaluationOptions::default();

        // A root reported as a reparse point with an admin-only link descriptor
        // must fail closed as unreadable and never be descended into.
        struct ReparseRoot(Tree);
        impl DirectorySource for ReparseRoot {
            type Error = ();
            fn is_reparse_point(&mut self, path: &str) -> Result<Option<bool>, ()> {
                Ok(Some(path == "C:\\PF"))
            }
            fn descriptor(&mut self, path: &str) -> Result<Option<ReadDescriptor>, ()> {
                self.0.descriptor(path)
            }
            fn subdirectories(&mut self, path: &str) -> Result<Listing, ()> {
                self.0.subdirectories(path)
            }
        }
        let mut cache = WritabilityCache::default();
        let r = enumerate_user_writable_dirs(
            &["C:\\PF".to_owned()],
            &mut ReparseRoot(tree()),
            &opts,
            &EnumerateOptions::default(),
            &mut cache,
        )
        .unwrap();
        assert_eq!(r.dirs.len(), 1);
        assert_eq!(r.dirs[0].path, "C:\\PF");
        assert!(r.dirs[0].unreadable);
        assert_eq!(r.visited, 1);

        // Even with prune_writable = false, reparse roots are not descended into.
        let r_noprune = enumerate_user_writable_dirs(
            &["C:\\PF".to_owned()],
            &mut ReparseRoot(tree()),
            &opts,
            &EnumerateOptions {
                prune_writable: false,
                ..EnumerateOptions::default()
            },
            &mut cache,
        )
        .unwrap();
        assert_eq!(r_noprune.dirs.len(), 1);
        assert!(r_noprune.dirs[0].unreadable && r_noprune.truncated);
        assert_eq!(r_noprune.incomplete, ["C:\\PF"]);
        assert_eq!(r_noprune.visited, 1);

        // A source relying on the default `is_reparse_point` (`Ok(None)`) fails closed.
        struct DefaultReparse(Tree);
        impl DirectorySource for DefaultReparse {
            type Error = ();
            fn descriptor(&mut self, path: &str) -> Result<Option<ReadDescriptor>, ()> {
                self.0.descriptor(path)
            }
            fn subdirectories(&mut self, path: &str) -> Result<Listing, ()> {
                self.0.subdirectories(path)
            }
        }
        let r_unknown = enumerate_user_writable_dirs(
            &["C:\\PF".to_owned()],
            &mut DefaultReparse(tree()),
            &opts,
            &EnumerateOptions::default(),
            &mut cache,
        )
        .unwrap();
        assert_eq!(r_unknown.dirs.len(), 1);
        assert!(r_unknown.dirs[0].unreadable);
    }
}
