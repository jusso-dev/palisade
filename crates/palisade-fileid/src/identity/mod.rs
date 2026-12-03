//! Unified file identity record (`fileid.v1`) composed across computation tiers.

#![forbid(unsafe_code)]

mod compose;
pub mod masquerade;
pub mod protected;
mod read_budget;
mod recommend;
mod record;
pub mod strength;
mod tier;

pub use compose::{
    ContentRules, IdentifyError, IdentityContext, MAX_IN_MEMORY, identify, identify_bytes,
    identify_open, identify_open_with_hash_workers, identify_open_with_read_budget,
    identify_with_parallel_hashes,
};
pub use protected::{
    DEFAULT_LIST_VERSION, ExpectedDir, ExpectedSigner, ProtectedBinary, ProtectedList,
    ProtectedVendor,
};
pub use read_budget::ContentReadBudget;
pub use recommend::{MASQUERADE_THRESHOLD, Recommendation, RuleLevel, recommend};
pub use record::{
    AuthenticodeSummary, CatalogMatchSummary, CatalogState, CertBrief, ChainSummary,
    ContentTagsSummary, Derived, EffectiveName, ElevationSummary, EmbeddedState, ExportSummary,
    Field, FileIdSummary, FileIdentity, FsInfo, Hashes, IdentityError, InstallerSummary,
    ManifestSummary, Masquerade, MasqueradeReason, MotwSummary, NameInfo, NotYetDefined,
    OsComparisonSummary, OsCrossCheckSummary, OwnerSummary, PackageSummary, PathInfo, PdbSummary,
    PeSummary, Pending, PublisherProduct, ReparseSummary, SCHEMA_VERSION, ScriptSummary,
    SectionSummary, SignatureSummary, SigningState, SigningStateKind, StreamSummary,
    StreamsSummary, Timestamps, TrustSource, TrustedSigner, VersionSummary, VolumeSummary,
    WritableSummary,
};
pub use strength::{AttributeStrength, IdentityStrength};
pub use tier::{Tier, TierParseError, Tiers};

impl FileIdentity {
    /// Folds `other` (computed for other tiers of the same file) into `self`, returning `false` if they disagree.
    pub fn merge(&mut self, other: Self, ctx: &IdentityContext<'_>) -> bool {
        fn differ<T: PartialEq>(a: Option<T>, b: Option<T>) -> bool {
            matches!((a, b), (Some(a), Some(b)) if a != b)
        }
        fn final_path(id: &FileIdentity) -> Option<&str> {
            id.fs.path.computed().and_then(|p| p.final_path.as_deref())
        }
        let times = |id: &Self| id.timestamps.computed().copied();
        let (a_id, b_id) = (self.fs.file_id.computed(), other.fs.file_id.computed());
        let key_differs = differ(
            a_id.and_then(|f| f.volume_serial),
            b_id.and_then(|f| f.volume_serial),
        ) || differ(
            a_id.and_then(|f| f.file_id.as_deref()),
            b_id.and_then(|f| f.file_id.as_deref()),
        ) || differ(
            a_id.and_then(|f| f.usn_journal_id),
            b_id.and_then(|f| f.usn_journal_id),
        ) || differ(a_id.and_then(|f| f.usn), b_id.and_then(|f| f.usn));
        let reads_content = |id: &Self| {
            [Tier::Classify, Tier::Hash, Tier::Trust, Tier::Deep]
                .iter()
                .any(|t| id.computed_tiers.contains(*t))
        };
        let content_unproven = reads_content(self)
            && reads_content(&other)
            && !matches!((&self.content_sha256, &other.content_sha256), (Some(a), Some(b)) if a == b);
        let disproven = self.path != other.path
            || self.name_hint != other.name_hint
            || differ(self.size.computed(), other.size.computed())
            || differ(self.content_sha256.as_ref(), other.content_sha256.as_ref())
            || content_unproven
            || differ(final_path(self), final_path(&other))
            || key_differs
            || differ(
                times(self).and_then(|t| t.modified),
                times(&other).and_then(|t| t.modified),
            )
            || differ(
                times(self).and_then(|t| t.created),
                times(&other).and_then(|t| t.created),
            );
        if disproven {
            return false;
        }
        self.requested_tiers = self.requested_tiers.union(other.requested_tiers);
        self.computed_tiers = self.computed_tiers.union(other.computed_tiers);
        self.size.absorb(other.size);
        if self.content_sha256.is_none() {
            self.content_sha256 = other.content_sha256;
        }
        self.timestamps.absorb(other.timestamps);
        self.kind.absorb(other.kind);
        self.pe.absorb(other.pe);
        self.hashes.absorb(other.hashes);
        self.signing_state.absorb(other.signing_state);
        self.signatures.absorb(other.signatures);
        self.catalog_matches.absorb(other.catalog_matches);
        self.installer.absorb(other.installer);
        self.package.absorb(other.package);
        self.script.absorb(other.script);
        self.content_tags.absorb(other.content_tags);
        self.os_cross_check.absorb(other.os_cross_check);
        self.fs.absorb(other.fs);
        for e in other.errors {
            if !self.errors.contains(&e) {
                self.errors.push(e);
            }
        }
        self.derived = compose::derived_for(self);
        self.masquerade =
            masquerade::assess(self, ctx.protected, ctx.code_trust, ctx.known_folders);
        self.strengths = strength::classify(self);
        true
    }
}

/// One difference between two identities, from [`compare`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Difference {
    /// The attribute.
    pub attribute: &'static str,
    /// Its value in the first record.
    pub a: Option<String>,
    /// Its value in the second record.
    pub b: Option<String>,
}

/// Rule-relevant attributes in which `a` and `b` differ.
#[must_use]
pub fn compare(a: &FileIdentity, b: &FileIdentity) -> Vec<Difference> {
    fn attrs(id: &FileIdentity) -> Vec<(&'static str, Option<String>)> {
        let (h, v, s) = (id.hashes.computed(), id.version(), id.trusted_signer());
        vec![
            ("sha256", h.and_then(|h| h.sha256.clone())),
            (
                "authenticode_sha256",
                h.and_then(|h| h.authenticode.computed())
                    .and_then(|a| a.sha256.clone()),
            ),
            (
                "signing_state",
                id.signing_state
                    .computed()
                    .map(|s| format!("{:?}", s.state).to_lowercase()),
            ),
            ("publisher", s.and_then(|s| s.publisher_name.clone())),
            ("publisher_dn", s.and_then(|s| s.publisher_dn.clone())),
            (
                "signer_leaf_sha256_thumbprint",
                s.and_then(|s| s.leaf.as_ref())
                    .map(|c| c.sha256_thumbprint.clone()),
            ),
            (
                "signer_pca_tbs_hash",
                s.and_then(|s| s.pca.as_ref())
                    .and_then(|c| c.tbs_hash.clone()),
            ),
            ("product_name", v.and_then(|v| v.product_name.clone())),
            ("company_name", v.and_then(|v| v.company_name.clone())),
            (
                "original_file_name",
                v.and_then(|v| v.original_file_name.clone()),
            ),
            ("file_version", v.and_then(|v| v.file_version_quad.clone())),
            (
                "product_version",
                v.and_then(|v| v.product_version_quad.clone()),
            ),
            ("file_name", id.name.file_name.clone()),
            ("size", id.size.computed().map(ToString::to_string)),
        ]
    }
    attrs(a)
        .into_iter()
        .zip(attrs(b))
        .filter(|((_, x), (_, y))| x != y)
        .map(|((attribute, a), (_, b))| Difference { attribute, a, b })
        .collect()
}
