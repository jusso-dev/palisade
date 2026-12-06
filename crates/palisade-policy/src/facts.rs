//! Observed facts about one object, as criteria see them (#31).
//!
//! The agent and the file-identity parser (#3, #4) compute facts. This
//! module only defines their shape, so evaluation stays pure: nothing here
//! reads a file or calls the OS. A fact that was not computed is absent,
//! and every criterion on an absent fact evaluates to
//! [`Tri::Unknown`](crate::ops::Tri::Unknown), never to a match.

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::path::{NormalizedPath, VolumeMap, normalize_with};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::{Field, FieldClass, LocationClass, OriginClass};

/// The local mount of this opened file's volume and the media classes the
/// OS established for it. A missing class or mount keeps its expansion unknown.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MediaMount {
    /// The drive root or mounted folder containing the file under its final name.
    pub root: Option<String>,
    /// Whether its volume holds removable or optical media.
    pub removable: Option<bool>,
    /// Whether its physical device is hot-pluggable.
    pub hot: Option<bool>,
}

/// Every fact about one object that the criteria of this version can test.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectFacts {
    /// Hash, version-resource and version facts, by field. Signer and path
    /// fields are not stored here; see [`Self::signers`] and [`Self::path`].
    values: BTreeMap<Field, String>,
    /// The object's path, if known.
    pub path: Option<PathFact>,
    /// Every signature on the object, embedded or from a catalog, if the
    /// signatures were examined. `Some(vec![])` means the object is known
    /// to be unsigned; `None` means nobody looked.
    pub signers: Option<Vec<SignerFact>>,
    /// The location classes the agent computed from the path, the volume
    /// and the writable-path scanner (#4, #39). `None` (or empty) means the
    /// engine classifies the path itself
    /// ([`crate::unknown::location::classify`]).
    pub location_class: Option<BTreeSet<LocationClass>>,
    /// Where the object came from (#4, #39). Two different states:
    ///
    /// - `None`: the agent's origin collection did not run or did not
    ///   report. That is a missing fact: the origin is `unknown`, but stage 6
    ///   cannot rule out any other origin, so every other origin's entry
    ///   applies too ([`crate::unknown::MissingFact::Origin`]). Under the
    ///   default `preexisting_policy: baseline_only`, that blocks the object.
    /// - `Some(set)`: collection ran, and `set` is every origin it found. An
    ///   empty set means it found no evidence, and is exactly `{unknown}`.
    ///
    /// Nothing turns one state into the other.
    pub origin: Option<BTreeSet<OriginClass>>,
}

impl ObjectFacts {
    /// No facts at all.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records the value of a hash, version-resource or version field.
    /// Hash values are hex digits in either case.
    ///
    /// Returns `false`, and records nothing, for a path or signer field:
    /// those come from [`Self::path`] and [`Self::signers`]. Nor for a
    /// context field, which comes from the
    /// [`EvaluationContext`](crate::context::EvaluationContext).
    pub fn set(&mut self, field: Field, value: impl Into<String>) -> bool {
        if is_stored(field) {
            self.values.insert(field, value.into());
            true
        } else {
            false
        }
    }

    /// The same as [`Self::set`], for building facts in one expression.
    /// A path, signer or context field is ignored.
    #[must_use]
    pub fn with(mut self, field: Field, value: impl Into<String>) -> Self {
        self.set(field, value);
        self
    }

    /// The same facts, with the path set.
    #[must_use]
    pub fn with_path(mut self, path: PathFact) -> Self {
        self.path = Some(path);
        self
    }

    /// The same facts, with the signatures set. An empty list means the
    /// object is known to be unsigned.
    #[must_use]
    pub fn with_signers(mut self, signers: Vec<SignerFact>) -> Self {
        self.signers = Some(signers);
        self
    }

    /// The same facts, with the location classes set.
    #[must_use]
    pub fn with_location_class(mut self, classes: impl IntoIterator<Item = LocationClass>) -> Self {
        self.location_class = Some(classes.into_iter().collect());
        self
    }

    /// The same facts, with the origins collection found. An empty list
    /// means collection ran and found nothing: origin `unknown`.
    #[must_use]
    pub fn with_origin(mut self, origins: impl IntoIterator<Item = OriginClass>) -> Self {
        self.origin = Some(origins.into_iter().collect());
        self
    }

    /// The recorded value of a hash, version-resource or version field.
    #[must_use]
    pub fn get(&self, field: Field) -> Option<&str> {
        self.values.get(&field).map(String::as_str)
    }

    /// The hash, version-resource and version fields that have a value.
    pub(crate) fn fields(&self) -> impl Iterator<Item = Field> + '_ {
        self.values.keys().copied()
    }
}

/// Whether a field's fact is stored in [`ObjectFacts::set`]'s map.
const fn is_stored(field: Field) -> bool {
    !field.is_context()
        && !field.is_signer()
        && !field.is_path_location()
        && !matches!(field.class(), FieldClass::Path | FieldClass::FileName)
}

/// The path of an object, normalised, with the facts that decide whether
/// the path can be trusted as an identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathFact {
    /// The final path, after symbolic links and junctions are resolved, with
    /// 8.3 short names expanded by the agent (#4).
    pub path: NormalizedPath,
    /// The same file under another name that rules may be written against:
    /// the UNC form of a path on a mapped network drive, or the drive form
    /// of a UNC path. Path criteria match if either form matches.
    pub alias: Option<NormalizedPath>,
    /// The agent could not expand an 8.3 short name in the path. Path
    /// criteria then evaluate to unknown, because the short name could be
    /// a spelling that a rule does not recognise.
    pub short_name_unresolved: bool,
    /// The volume's case folding is not known to be the standard NTFS
    /// upcase table ([`palisade_core::upcase`], #399): every network share,
    /// and a local volume formatted with another table. Two names that the
    /// standard table folds apart may be one name there (`ſetup.exe` and
    /// `SETUP.EXE` on a server that folds with Unicode), so a path test
    /// that misses by its folded key is not proof of a miss. A path test
    /// is then `Unknown` whenever its result would make the rule less
    /// strict: a miss of a `deny` or `audit`, and a match of a rule that
    /// lets the object run, trusts it or excludes it. `false` when the
    /// agent knows the table is the standard one, or did not say.
    pub fold_unknown: bool,
    /// Whether any component of the path lies in a case-sensitive directory
    /// (`FILE_CS_FLAG_CASE_SENSITIVE_DIR`, #328, #360). When `true`, path
    /// name criteria always compare with exact case regardless of
    /// `settings.case_sensitivity_defaults` or a criterion's own
    /// `case_sensitive` flag.
    pub case_sensitive_dir: bool,
    /// Whether any non-administrative principal can write the file or any
    /// directory above it, or change their permissions (#3, #4). `None`
    /// means it was not determined. A path only identifies an object
    /// when this is `Some(false)`.
    pub user_writable: Option<bool>,
    /// The kind of volume the file is on, as the agent reports it (#4,
    /// #39). `None` means not known: stage 6 then cannot rule out
    /// `removable`, `optical` or `network` for a drive path, nor rely on the
    /// classes that need a fixed volume ([`crate::unknown::location`]).
    pub volume: Option<crate::unknown::VolumeKind>,
    /// The volume's drive type as the OS reports it, in `snake_case`
    /// (`fixed`, `removable`, `network`, `cd_rom`, `ram_disk`), for
    /// `path.drive_type` (#328). `None`, or `unknown`, means not known.
    pub drive_type: Option<String>,
    /// The bus of the volume's disk, in `snake_case` (`usb`, `sata`,
    /// `nvme`, ...), for `path.bus` (#328). `None`, or `unknown`, means not
    /// known.
    pub bus: Option<String>,
    /// Whether some non-administrator may change the permissions or the
    /// owner of the file or a directory above it, for
    /// `path.user_can_change_acl` (#328). `None` means not determined.
    pub user_can_change_acl: Option<bool>,
    /// File-bound media evidence. Without a provider, callers may supply
    /// their own mounted roots through [`PathVariables`].
    pub media_mount: Option<MediaMount>,
    /// The caller's pre-resolution requested path before symlink, junction or
    /// reparse resolution (#559). `None` when no kernel minifilter observed it;
    /// `path.requested` criteria fail closed (`Unknown`) when absent and never
    /// fall back to [`Self::path`].
    pub requested: Option<String>,
}

impl PathFact {
    /// A path fact for `raw`, normalised with `volumes`. The ACL facts are
    /// unknown and the short name is taken as resolved.
    #[must_use]
    pub fn new(raw: &str, volumes: &VolumeMap) -> Self {
        Self {
            path: normalize_with(raw, volumes),
            alias: None,
            short_name_unresolved: false,
            fold_unknown: false,
            case_sensitive_dir: false,
            user_writable: None,
            volume: None,
            drive_type: None,
            bus: None,
            user_can_change_acl: None,
            media_mount: None,
            requested: None,
        }
    }

    /// The same path fact, with the pre-resolution requested path set (#559).
    #[must_use]
    pub fn with_requested(mut self, requested: impl Into<String>) -> Self {
        self.requested = Some(requested.into());
        self
    }

    /// The same path fact, with the volume kind set.
    #[must_use]
    pub const fn with_volume(mut self, volume: crate::unknown::VolumeKind) -> Self {
        self.volume = Some(volume);
        self
    }

    /// The same fact, on a volume whose case folding is not known
    /// ([`Self::fold_unknown`]).
    #[must_use]
    pub const fn with_fold_unknown(mut self) -> Self {
        self.fold_unknown = true;
        self
    }

    /// The same fact, in a case-sensitive directory
    /// ([`Self::case_sensitive_dir`]).
    #[must_use]
    pub const fn with_case_sensitive_dir(mut self) -> Self {
        self.case_sensitive_dir = true;
        self
    }

    /// Whether path names can be compared by their folded keys: the short
    /// name was expanded, the path is a drive or UNC path, the volume's
    /// case folding is the standard one, and no component is in a
    /// case-sensitive directory. A path that is an identity anchor (a draft
    /// allow, a cached decision key) needs this.
    #[must_use]
    pub fn keys_reliable(&self) -> bool {
        !self.short_name_unresolved
            && !self.fold_unknown
            && !self.case_sensitive_dir
            && self.path.is_resolved()
    }

    /// The same fact, with `user_writable` set.
    #[must_use]
    pub const fn with_user_writable(mut self, writable: bool) -> Self {
        self.user_writable = Some(writable);
        self
    }

    /// What a `path.*` location field (#328) reads from this fact.
    /// [`Field::is_path_location`] fields only; any other is unknown.
    #[must_use]
    pub fn location(&self, field: Field) -> PathLocation<'_> {
        use palisade_core::path::PathKind;
        fn known(v: Option<&String>) -> Option<&str> {
            v.map(String::as_str)
                .filter(|t| !t.is_empty() && *t != "unknown")
        }
        let unc = core::iter::once(&self.path)
            .chain(&self.alias)
            .find(|p| p.kind() == PathKind::Unc);
        // On a share: a UNC form, or a network volume. Not on one: a
        // resolved path on a volume known to be local. Otherwise, such as
        // a mapped drive with no UNC form recorded, it is not known.
        let on_share = if unc.is_some() {
            Some(true)
        } else if !self.path.is_resolved() {
            None
        } else {
            match self.volume {
                Some(crate::unknown::VolumeKind::Network) => Some(true),
                Some(_) => Some(false),
                None => None,
            }
        };
        match field {
            Field::PathDriveType => PathLocation::Text(known(self.drive_type.as_ref())),
            Field::PathBus => PathLocation::Text(known(self.bus.as_ref())),
            Field::PathIsUnc => PathLocation::Bool(on_share),
            Field::PathIsAds => PathLocation::Bool(Some(self.path.stream().is_some())),
            Field::PathUserCanChangeAcl => PathLocation::Bool(self.user_can_change_acl),
            Field::PathShare => match (unc, on_share) {
                (Some(p), _) => PathLocation::Text(Some(p.root())),
                (None, Some(false)) => PathLocation::None,
                // A network volume whose UNC form is not recorded.
                (None, _) => PathLocation::Text(None),
            },
            _ => PathLocation::Text(None),
        }
    }

    /// Whether the path can be trusted as an identity (#31, #328): the
    /// file is on a fixed local volume, and no non-administrative principal
    /// can write it or a directory above it. An ACL only protects a path on
    /// a local fixed disk: a removable disk can be prepared elsewhere with
    /// any ACL, and a network share's server decides what its folders hold.
    /// An unknown volume kind or ACL fact is not proof.
    #[must_use]
    pub const fn acl_proven(&self) -> bool {
        matches!(self.user_writable, Some(false))
            && matches!(self.volume, Some(crate::unknown::VolumeKind::Fixed))
    }
}

/// What a `path.*` location field reads from a [`PathFact`] (#328).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathLocation<'a> {
    /// A text fact, or `None` if it is not known.
    Text(Option<&'a str>),
    /// A yes-or-no fact, or `None` if it is not known.
    Bool(Option<bool>),
    /// Known to have no value: a file on no share has no `path.share`.
    None,
}

/// One signature on an object, with the facts about its signer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerFact {
    /// The result of verifying the signature and its chain.
    pub status: SignerStatus,
    /// Where the signature came from.
    pub source: SignatureSource,
    /// The common name of the leaf certificate's subject.
    pub publisher: Option<String>,
    /// The common name of the leaf certificate's issuer.
    pub issuer: Option<String>,
    /// The SHA-256 thumbprint of the leaf certificate, as hex.
    pub leaf_thumbprint_sha256: Option<String>,
    /// The other facts about the signature and its chain (#31, #48, #49).
    pub details: SignerDetails,
}

impl SignerFact {
    /// A signature with `status` from `source`, and no other facts.
    #[must_use]
    pub fn new(status: SignerStatus, source: SignatureSource) -> Self {
        Self {
            status,
            source,
            publisher: None,
            issuer: None,
            leaf_thumbprint_sha256: None,
            details: SignerDetails::default(),
        }
    }
}

/// Facts about one signature beyond its leaf's names and thumbprint
/// (#31). As everywhere, `None` means not determined, and every criterion
/// that needs the fact is then unknown for this signature.
///
/// Hashes and thumbprints are hex, in either case.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignerDetails {
    /// The organisation (`O`) of the leaf certificate's subject.
    pub subject_organization: Option<String>,
    /// The leaf certificate's whole subject, as RFC 4514 writes it.
    pub subject_dn: Option<String>,
    /// The SHA-1 thumbprint of the leaf certificate.
    pub leaf_thumbprint_sha1: Option<String>,
    /// The subject common name of the highest certificate below the root,
    /// as the signature provides it (the PCA).
    pub pca: Option<String>,
    /// The SHA-256 thumbprint of the chain's root certificate.
    pub root_thumbprint_sha256: Option<String>,
    /// The SHA-1 thumbprint of the chain's root certificate.
    pub root_thumbprint_sha1: Option<String>,
    /// The TBS hash of the leaf certificate, under the digest of its own
    /// signature algorithm.
    pub leaf_tbs_hash: Option<String>,
    /// The TBS hashes of every certificate between the leaf and the root.
    /// `Some(vec![])` means the leaf was issued by the root.
    pub intermediate_tbs_hashes: Option<Vec<String>>,
    /// The TBS hash of the root certificate.
    pub root_tbs_hash: Option<String>,
    /// The SHA-256 of the leaf certificate's DER `SubjectPublicKeyInfo`
    /// (#318): its public key, the same in every certificate issued for it.
    pub leaf_spki_sha256: Option<String>,
    /// The key hashes of every certificate between the leaf and the root.
    /// `Some(vec![])` means the leaf was issued by the root.
    pub intermediate_spki_sha256: Option<Vec<String>>,
    /// The key hash of the root certificate.
    pub root_spki_sha256: Option<String>,
    /// The leaf certificate's extended key usages, as dotted OIDs.
    /// `Some(vec![])` when the extension is absent.
    pub eku: Option<Vec<String>>,
    /// When a trusted timestamp countersignature shows the signature was
    /// made, in seconds since the Unix epoch (UTC). `None` when there is
    /// no trusted timestamp: the signer's own claimed signing time is never
    /// used, because whoever holds the key can write any time there.
    pub timestamp: Option<i64>,
    /// Whether the signature carries an RFC 3161 timestamp that verifies.
    pub countersigned: Option<bool>,
    /// The public key of every certificate in the chain, leaf first.
    pub keys: Option<Vec<KeyFact>>,
    /// Every digest algorithm the signature uses: for the file digest, the
    /// signer information and the signature of each chain certificate.
    pub algorithms: Option<Vec<DigestAlgorithm>>,
}

/// The public key of one chain certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyFact {
    /// The algorithm.
    pub kind: KeyKind,
    /// The key size in bits: the RSA modulus, or the curve's size.
    pub bits: u32,
}

impl KeyFact {
    /// The key's strength in RSA-equivalent bits (NIST SP 800-57 part 1,
    /// table 2), so one `min_key_bits` covers RSA and elliptic-curve keys:
    /// an RSA key counts its modulus; a curve of 224, 256, 384 or 521 bits
    /// counts as 2048, 3072, 7680 or 15360; a smaller curve as 1024. `None`
    /// for another algorithm, which no bound can be checked against.
    #[must_use]
    pub const fn rsa_equivalent_bits(self) -> Option<u32> {
        match self.kind {
            KeyKind::Rsa => Some(self.bits),
            KeyKind::Ec => Some(match self.bits {
                512.. => 15_360,
                384.. => 7680,
                256.. => 3072,
                224.. => 2048,
                _ => 1024,
            }),
            KeyKind::Other => None,
        }
    }
}

/// The algorithm of a public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyKind {
    /// RSA.
    Rsa,
    /// An elliptic-curve key on a named prime curve.
    Ec,
    /// Any other algorithm.
    Other,
}

/// A digest algorithm a signature uses (#31, ADR 0008).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DigestAlgorithm {
    /// MD2.
    Md2,
    /// MD5.
    Md5,
    /// SHA-1.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl DigestAlgorithm {
    /// Every algorithm.
    pub const ALL: [Self; 6] = [
        Self::Md2,
        Self::Md5,
        Self::Sha1,
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
    ];
}

/// The result of verifying one signature (#31, #48). An unsigned object
/// has no [`SignerFact`] at all.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SignerStatus {
    /// The signature and chain verify, and the certificate is in date.
    Valid,
    /// The certificate has expired, but a trusted timestamp shows that the
    /// signature was made while it was valid.
    ValidExpiredTimestamped,
    /// The signature verifies through a signed catalog.
    CatalogSigned,
    /// The certificate has expired, with no trusted timestamp.
    Expired,
    /// The certificate has been revoked.
    Revoked,
    /// The chain ends at a root that is not trusted.
    UntrustedRoot,
    /// The file's content does not match the signed digest.
    DigestMismatch,
}

impl SignerStatus {
    /// Every status.
    pub const ALL: [Self; 7] = [
        Self::Valid,
        Self::ValidExpiredTimestamped,
        Self::CatalogSigned,
        Self::Expired,
        Self::Revoked,
        Self::UntrustedRoot,
        Self::DigestMismatch,
    ];

    /// Whether the signer may vouch for an object's identity: the default
    /// accepted statuses of #31.
    #[must_use]
    pub const fn is_trusted(self) -> bool {
        matches!(
            self,
            Self::Valid | Self::ValidExpiredTimestamped | Self::CatalogSigned
        )
    }
}

/// Where a signature came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureSource {
    /// Embedded in the file.
    Embedded,
    /// From a signed catalog that lists the file's hash.
    Catalog,
}

/// A path variable that a criterion value may start with, such as
/// `%PROGRAMFILES%` (#31).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathVariable {
    /// `%WINDIR%`: the Windows directory.
    Windir,
    /// `%SYSTEM32%`: the native and the 32-bit system directories.
    System32,
    /// `%PROGRAMFILES%`: both program-files directories.
    ProgramFiles,
    /// `%PROGRAMDATA%`.
    ProgramData,
    /// `%OSDRIVE%`: the drive Windows is installed on.
    OsDrive,
    /// `%USERPROFILE%`, for the user the process runs as.
    UserProfile,
    /// `%APPDATA%`, for the user the process runs as.
    AppData,
    /// `%LOCALAPPDATA%`, for the user the process runs as.
    LocalAppData,
    /// `%TEMP%` or `%TMP%`, for the user the process runs as.
    Temp,
    /// `%PUBLIC%`: the shared user profile.
    Public,
    /// `%REMOVABLE%`: the root of every volume on removable media, such
    /// as an optical disc or a memory card (#31, #328). The Windows agent
    /// supplies the opened file's own mount.
    Removable,
    /// `%HOT%`: the root of every volume on a hot-pluggable disk, such as
    /// a USB or eSATA disk (#31, #328). The Windows agent supplies the
    /// opened file's own mount.
    Hot,
}

impl PathVariable {
    /// Every variable.
    pub const ALL: [Self; 12] = [
        Self::Windir,
        Self::System32,
        Self::ProgramFiles,
        Self::ProgramData,
        Self::OsDrive,
        Self::UserProfile,
        Self::AppData,
        Self::LocalAppData,
        Self::Temp,
        Self::Public,
        Self::Removable,
        Self::Hot,
    ];

    /// The variable with this name, without the `%` signs, in any case.
    /// `TMP` is another name for `TEMP`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        let upper = name.to_ascii_uppercase();
        Some(match upper.as_str() {
            "WINDIR" => Self::Windir,
            "SYSTEM32" => Self::System32,
            "PROGRAMFILES" => Self::ProgramFiles,
            "PROGRAMDATA" => Self::ProgramData,
            "OSDRIVE" => Self::OsDrive,
            "USERPROFILE" => Self::UserProfile,
            "APPDATA" => Self::AppData,
            "LOCALAPPDATA" => Self::LocalAppData,
            "TEMP" | "TMP" => Self::Temp,
            "PUBLIC" => Self::Public,
            "REMOVABLE" => Self::Removable,
            "HOT" => Self::Hot,
            _ => return None,
        })
    }
}

/// What each path variable expands to, for one evaluation. Per-user
/// variables hold the values for the user the process runs as.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathVariables {
    values: BTreeMap<PathVariable, Vec<NormalizedPath>>,
}

impl PathVariables {
    /// No configured roots. A media variable may still use an observed mount.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets what `variable` expands to. A variable may have several values
    /// (`%PROGRAMFILES%` names both program-files directories), and a
    /// criterion matches if any of them matches. Values that are not drive
    /// or UNC paths, or that name a stream, are ignored, and an empty list
    /// unsets the variable.
    pub fn set(&mut self, variable: PathVariable, values: &[&str]) {
        let values: Vec<NormalizedPath> = values
            .iter()
            .map(|v| palisade_core::path::normalize(v))
            .filter(|p| p.is_resolved() && p.stream().is_none())
            .collect();
        if values.is_empty() {
            self.values.remove(&variable);
        } else {
            self.values.insert(variable, values);
        }
    }

    /// The same, for building variables in one expression.
    #[must_use]
    pub fn with(mut self, variable: PathVariable, values: &[&str]) -> Self {
        self.set(variable, values);
        self
    }

    /// What `variable` expands to; empty if it is not set.
    #[must_use]
    pub fn get(&self, variable: PathVariable) -> &[NormalizedPath] {
        self.values.get(&variable).map_or(&[], Vec::as_slice)
    }
}
