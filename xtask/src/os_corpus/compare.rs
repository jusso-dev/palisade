//! Field-by-field comparison of `pal fileid inspect` records with the OS's
//! own answers (#331).
//!
//! Every field is counted by outcome. A more permissive trust verdict
//! always fails. Missing or different values for a gated hash, version
//! field, signer TBS or installer property also fail when the OS supplies
//! that value. A stricter signing verdict is reported separately.
//!
//! osquery's `file.file_version` is not the file's own version for OS
//! files. osquery reads `VS_FIXEDFILEINFO` through `GetFileVersionInfoW`,
//! and its manifest (`tools/osquery.manifest.in`) declares no
//! `supportedOS` compatibility, so Windows hands it the version a
//! manifest-less process sees: `6.2` (Windows 8) for an OS file that is
//! `10.0`, with the build and revision kept. `FileVersionInfo` in Windows
//! PowerShell 5.1 (manifested) reads the real quad, and agrees with
//! palisade-fileid. A `6.2` from osquery where palisade-fileid reads a
//! later major.minor and the same build.revision is counted as
//! [`Kind::OsCompatVersion`], not a mismatch; any other difference still
//! fails.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::{Value, json};

/// How one field of one file compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// Both sides give the same value.
    Agree,
    /// Neither side has a value (a version resource on a script).
    BothAbsent,
    /// palisade-fileid has no value, or says "unverified".
    FileidUnknown,
    /// The OS source has no value for this file.
    OsAbsent,
    /// The OS source could not decide (an unknown error, a revocation
    /// server it could not reach), so the answer proves nothing.
    OsInconclusive,
    /// A version-resource string differs because the OS reads it from the
    /// file's language resource satellite (`.mui`), and palisade-fileid
    /// from the file itself.
    MuiResource,
    /// The OS reports the compatibility version (`6.2`) a manifest-less
    /// process is shown for an OS file, with the same build and revision.
    OsCompatVersion,
    /// palisade-fileid rejects or distrusts what the OS accepts.
    Stricter,
    /// Both have values and they differ.
    Mismatch,
    /// palisade-fileid accepts what the OS rejects. Always a failure.
    Permissive,
}

impl Kind {
    /// Its name in the summary.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Agree => "agree",
            Self::BothAbsent => "both_absent",
            Self::FileidUnknown => "fileid_unknown",
            Self::OsAbsent => "os_absent",
            Self::OsInconclusive => "os_inconclusive",
            Self::MuiResource => "mui_resource",
            Self::OsCompatVersion => "os_compat_version",
            Self::Stricter => "fileid_stricter",
            Self::Mismatch => "mismatch",
            Self::Permissive => "fileid_more_permissive",
        }
    }
}

/// A compared field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Field {
    /// `<palisade-fileid attribute> (<OS source>)`.
    pub name: &'static str,
    /// A mismatch fails the run.
    pub gated: bool,
}

const fn gated(name: &'static str) -> Field {
    Field { name, gated: true }
}

const fn info(name: &'static str) -> Field {
    Field { name, gated: false }
}

pub const SIZE_OSQ: Field = gated("size (osquery file)");
pub const SHA256_PS: Field = gated("sha256 (Get-FileHash)");
pub const SHA256_OSQ: Field = gated("sha256 (osquery hash)");
pub const SHA1_PS: Field = gated("sha1 (Get-FileHash)");
pub const SHA1_OSQ: Field = gated("sha1 (osquery hash)");
pub const MD5_PS: Field = gated("md5 (Get-FileHash)");
pub const SHA384_PS: Field = gated("sha384 (Get-FileHash)");
pub const SHA512_PS: Field = gated("sha512 (Get-FileHash)");
pub const MD5_OSQ: Field = gated("md5 (osquery hash)");
pub const AUTH_SHA256: Field = gated("authenticode_sha256 (code integrity policy cmdlets)");
pub const AUTH_SHA1: Field = gated("authenticode_sha1 (code integrity policy cmdlets)");
pub const PAGE_SHA256: Field = gated("page_sha256 (code integrity policy cmdlets)");
pub const PAGE_SHA1: Field = gated("page_sha1 (code integrity policy cmdlets)");
pub const FILE_VERSION_PS: Field = gated("file_version_quad (FileVersionInfo)");
pub const PRODUCT_VERSION_PS: Field = gated("product_version_quad (FileVersionInfo)");
pub const FILE_VERSION_OSQ: Field = gated("file_version_quad (osquery file)");
pub const PRODUCT_VERSION_OSQ: Field = gated("product_version_quad (osquery file)");
pub const ORIGINAL_PS: Field = gated("original_file_name (FileVersionInfo)");
pub const ORIGINAL_OSQ: Field = gated("original_file_name (osquery file)");
pub const COMPANY_PS: Field = gated("company_name (FileVersionInfo)");
pub const PRODUCT_PS: Field = gated("product_name (FileVersionInfo)");
pub const DESCRIPTION_PS: Field = gated("file_description (FileVersionInfo)");
pub const INTERNAL_PS: Field = gated("internal_name (FileVersionInfo)");
pub const SIGNING_PS: Field = info("signing_state (Get-AuthenticodeSignature)");
pub const SIGNING_OSQ: Field = info("signing_state (osquery authenticode)");
pub const SIGNING_SIGNTOOL: Field = info("signing_state (signtool verify /pa /a)");
pub const EMBEDDED_PS: Field = info("embedded_signature (Get-AuthenticodeSignature)");
pub const SIG_KIND_PS: Field = info("signature_kind (Get-AuthenticodeSignature)");
pub const SIGNER_TBS: Field = gated("signer TBS hash (Crypt32)");
pub const SIGNER_THUMB_PS: Field = info("signer_sha1_thumbprint (Get-AuthenticodeSignature)");
pub const SIGNER_CN_OSQ: Field = info("signer_subject_cn (osquery authenticode)");
pub const SIGNER_SERIAL_OSQ: Field = info("signer_serial (osquery authenticode)");
pub const MSI_PACKAGE_CODE: Field = gated("installer.package_code (Windows Installer)");
pub const MSI_PRODUCT_CODE: Field = gated("installer.product_code (Windows Installer)");
pub const MSI_UPGRADE_CODE: Field = gated("installer.upgrade_code (Windows Installer)");
pub const MSI_VERSION: Field = gated("installer.product_version (Windows Installer)");
pub const MSI_MANUFACTURER: Field = gated("installer.manufacturer (Windows Installer)");
pub const MSI_PRODUCT_NAME: Field = gated("installer.product_name (Windows Installer)");

/// Examples kept per field and kind, for the report.
const MAX_EXAMPLES: usize = 8;
/// Examples kept for the signing verdict, so every file palisade-fileid
/// could not verify is listed.
const MAX_SIGNING_EXAMPLES: usize = 60;

/// The counts, and a few examples of everything that is not agreement.
#[derive(Debug, Default)]
pub struct Tally {
    pub counts: BTreeMap<Field, BTreeMap<Kind, usize>>,
    pub examples: BTreeMap<(Field, Kind), Vec<String>>,
    /// OS answer -> palisade-fileid state -> files, from
    /// Get-AuthenticodeSignature.
    pub signing_matrix: BTreeMap<String, BTreeMap<String, usize>>,
}

impl Tally {
    fn add(&mut self, field: Field, kind: Kind, path: &str, detail: impl FnOnce() -> String) {
        *self
            .counts
            .entry(field)
            .or_default()
            .entry(kind)
            .or_default() += 1;
        if !matches!(kind, Kind::Agree | Kind::BothAbsent) {
            let list = self.examples.entry((field, kind)).or_default();
            let cap = if field == SIGNING_PS {
                MAX_SIGNING_EXAMPLES
            } else {
                MAX_EXAMPLES
            };
            if list.len() < cap {
                list.push(format!("{path}: {}", detail()));
            }
        }
    }

    /// Every permissive answer and every missing or different gated value.
    pub fn failures(&self) -> usize {
        self.counts
            .iter()
            .map(|(field, kinds)| {
                kinds.get(&Kind::Permissive).copied().unwrap_or(0)
                    + if field.gated {
                        kinds.get(&Kind::Mismatch).copied().unwrap_or(0)
                            + kinds.get(&Kind::FileidUnknown).copied().unwrap_or(0)
                    } else {
                        0
                    }
            })
            .sum()
    }

    /// The counts as JSON: field -> kind -> files.
    pub fn counts_json(&self) -> Value {
        let mut fields = serde_json::Map::new();
        for (field, kinds) in &self.counts {
            let mut k = serde_json::Map::new();
            for (kind, n) in kinds {
                k.insert(kind.name().to_owned(), json!(n));
            }
            fields.insert(field.name.to_owned(), Value::Object(k));
        }
        Value::Object(fields)
    }

    /// The report: a table of the counts, then the examples.
    pub fn report(&self) -> String {
        let mut out = String::from(
            "| field | gated | agree | fileid stricter | fileid unknown | OS absent or inconclusive | other | mismatch | fileid more permissive |\n\
             |---|---|---|---|---|---|---|---|---|\n",
        );
        for (field, kinds) in &self.counts {
            let n = |k: Kind| kinds.get(&k).copied().unwrap_or(0);
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                field.name,
                if field.gated { "yes" } else { "no" },
                n(Kind::Agree),
                n(Kind::Stricter),
                n(Kind::FileidUnknown),
                n(Kind::OsAbsent) + n(Kind::OsInconclusive),
                n(Kind::BothAbsent) + n(Kind::MuiResource) + n(Kind::OsCompatVersion),
                n(Kind::Mismatch),
                n(Kind::Permissive),
            );
        }
        for ((field, kind), list) in &self.examples {
            let _ = writeln!(out, "\n{} / {}:", field.name, kind.name());
            for line in list {
                let _ = writeln!(out, "- {line}");
            }
        }
        out
    }
}

/// A string at a JSON pointer, trimmed, `None` when absent or empty.
fn text(v: Option<&Value>, ptr: &str) -> Option<String> {
    let s = v?.pointer(ptr)?;
    let s = match s {
        Value::String(s) => s.trim().to_owned(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    (!s.is_empty()).then_some(s)
}

/// FileVersionInfo also emits a zero quad when no fixed block exists. Older
/// observations lack the explicit presence bit, so a zero can match missing
/// or literal zero on those records. A nonzero value still has to match.
fn os_quad(os: Option<&Value>, key: &str, fileid: Option<&str>) -> Option<String> {
    let value = text(os, key)?;
    let fixed = os?.get("has_fixed_version").and_then(Value::as_bool);
    if fixed == Some(false) || (fixed.is_none() && fileid.is_none() && value == "0.0.0.0") {
        None
    } else {
        Some(value)
    }
}

/// The general rule for two optional values.
fn values(fid: Option<&str>, os: Option<&str>, eq: impl Fn(&str, &str) -> bool) -> Kind {
    match (fid, os) {
        (None, None) => Kind::BothAbsent,
        (None, Some(_)) => Kind::FileidUnknown,
        (Some(_), None) => Kind::OsAbsent,
        (Some(a), Some(b)) if eq(a, b) => Kind::Agree,
        (Some(_), Some(_)) => Kind::Mismatch,
    }
}

/// osquery's version quad against palisade-fileid's: equal, or the
/// compatibility version Windows shows a manifest-less process (see the
/// module docs).
fn versions_osq(fid: Option<&str>, os: Option<&str>) -> Kind {
    match values(fid, os, same) {
        Kind::Mismatch if os.zip(fid).is_some_and(|(o, f)| compat_version(o, f)) => {
            Kind::OsCompatVersion
        }
        k => k,
    }
}

/// `os` is `6.2.<build>.<revision>` and `real` a later major.minor with the
/// same build and revision.
fn compat_version(os: &str, real: &str) -> bool {
    let parts = |q: &str| -> Option<[u32; 4]> {
        let mut it = q.split('.').map(|p| p.parse::<u32>().ok());
        let quad = [it.next()??, it.next()??, it.next()??, it.next()??];
        it.next().is_none().then_some(quad)
    };
    match (parts(os), parts(real)) {
        (Some([6, 2, ob, or]), Some([rm, rn, rb, rr])) => (rm, rn) > (6, 2) && (ob, or) == (rb, rr),
        _ => false,
    }
}

fn same_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn same(a: &str, b: &str) -> bool {
    a == b
}

/// A GUID, with or without braces, in any case.
fn same_guid(a: &str, b: &str) -> bool {
    let strip = |s: &str| {
        s.trim_matches(|c| c == '{' || c == '}')
            .to_ascii_lowercase()
    };
    strip(a) == strip(b)
}

/// A serial number in hex, without leading zero bytes.
fn serial(s: &str) -> String {
    let s = s.to_ascii_lowercase();
    let mut t = s.as_str();
    while t.len() > 2 && t.starts_with("00") {
        t = &t[2..];
    }
    t.to_owned()
}

/// `OriginalFilename` as the OS reports it, less the `.mui` the language
/// satellite adds (`NOTEPAD.EXE.MUI`) when palisade-fileid's has none.
fn os_original(os: &str, fid: Option<&str>) -> String {
    let fid_mui = fid.is_some_and(|f| f.to_ascii_lowercase().ends_with(".mui"));
    match os.len().checked_sub(4) {
        Some(at) if !fid_mui && os.get(at..).is_some_and(|t| t.eq_ignore_ascii_case(".mui")) => {
            os[..at].to_owned()
        }
        _ => os.to_owned(),
    }
}

/// Leaf certificates from embedded signatures and matching catalogs.
fn signer_certificates(fid: &Value) -> impl Iterator<Item = &Value> {
    let entries = |field: &str| {
        fid.pointer(field)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    };
    entries("/signatures/value")
        .filter_map(|s| s.pointer("/chain/leaf"))
        .chain(entries("/catalog_matches/value").filter_map(|c| c.get("signer")))
        .filter(|v| v.is_object())
}

/// Signer thumbprints, subject common names and serial numbers for OS comparisons.
fn signers(fid: &Value) -> Vec<(String, String, String)> {
    signer_certificates(fid)
        .map(|c| {
            let get = |k: &str| {
                c.get(k)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase()
            };
            (get("sha1_thumbprint"), get("subject_cn"), get("serial"))
        })
        .collect()
}

/// palisade-fileid's verdict against Get-AuthenticodeSignature's status.
pub fn signing_vs_ps(state: Option<&str>, os: Option<&str>) -> Kind {
    match (state, os) {
        (None, _) | (Some("unverified"), Some(_)) => Kind::FileidUnknown,
        (_, None) => Kind::OsAbsent,
        (Some("trusted"), Some("Valid")) => Kind::Agree,
        (Some("trusted"), Some("UnknownError")) => Kind::OsInconclusive,
        (Some("trusted"), Some(_)) => Kind::Permissive,
        (Some(_), Some("Valid")) => Kind::Stricter,
        (Some("unsigned"), Some("NotSigned" | "NotSupportedFileFormat"))
        | (Some("invalid"), Some("HashMismatch"))
        | (Some("untrusted"), Some("NotTrusted")) => Kind::Agree,
        (Some(_), Some("UnknownError")) => Kind::OsInconclusive,
        (Some(_), Some(_)) => Kind::Mismatch,
    }
}

/// palisade-fileid's verdict against osquery's `authenticode.result`. Its
/// `untrusted` is every other trust-provider error, including a revocation
/// server it could not reach, so it decides nothing. Its catalog lookup
/// uses the first catalog API, which hashes members with SHA-1 only, so a
/// file a catalog lists by SHA-256 alone comes back `missing`: where
/// palisade-fileid's trust comes from a catalog (`source`), `missing`
/// decides nothing either.
pub fn signing_vs_osquery(state: Option<&str>, source: Option<&str>, os: Option<&str>) -> Kind {
    match (state, os) {
        (None, _) | (Some("unverified"), Some(_)) => Kind::FileidUnknown,
        (_, None) => Kind::OsAbsent,
        (Some("trusted"), Some("trusted" | "valid")) => Kind::Agree,
        (Some("trusted"), Some("untrusted")) => Kind::OsInconclusive,
        (Some("trusted"), Some("missing")) if source == Some("catalog") => Kind::OsInconclusive,
        (Some("trusted"), Some(_)) => Kind::Permissive,
        (Some(_), Some("trusted" | "valid")) => Kind::Stricter,
        (Some("unsigned"), Some("missing"))
        | (Some("invalid"), Some("invalid"))
        | (Some("untrusted"), Some("untrusted" | "distrusted")) => Kind::Agree,
        (Some(_), Some(_)) => Kind::Mismatch,
    }
}

/// palisade-fileid's verdict against `signtool verify /pa /a`'s exit code.
/// signtool's catalog search and options vary with the SDK, so a failure
/// where palisade-fileid trusts is reported as inconclusive, not failed;
/// Get-AuthenticodeSignature and osquery gate.
pub fn signing_vs_signtool(state: Option<&str>, exit: Option<i64>) -> Kind {
    match (state, exit) {
        (None, _) | (Some("unverified"), Some(_)) => Kind::FileidUnknown,
        (_, None) => Kind::OsAbsent,
        (Some("trusted"), Some(0)) => Kind::Agree,
        (Some("trusted"), Some(_)) => Kind::OsInconclusive,
        (Some(_), Some(0)) => Kind::Stricter,
        (Some(_), Some(_)) => Kind::Agree,
    }
}

/// The embedded signatures alone, where the OS's answer is about them: not
/// when it reports a catalog, which it does for a file signed both ways.
pub fn embedded_vs_ps(embedded: Option<&str>, status: Option<&str>, kind: Option<&str>) -> Kind {
    match (embedded, status, kind) {
        (None | Some("not_checked"), _, _) => Kind::FileidUnknown,
        (_, None, _) | (_, _, Some("Catalog")) => Kind::OsAbsent,
        (Some("valid"), Some("HashMismatch"), _) => Kind::Permissive,
        (Some("valid"), Some("Valid"), _)
        | (Some("invalid"), Some("HashMismatch"), _)
        | (Some("unsigned"), Some("NotSigned" | "NotSupportedFileFormat"), _) => Kind::Agree,
        (Some("invalid"), Some("Valid"), _) => Kind::Stricter,
        (Some("valid" | "invalid"), Some("NotTrusted" | "UnknownError"), _) => Kind::OsInconclusive,
        (Some(_), Some(_), _) => Kind::Mismatch,
    }
}

/// Where the signature is, as the OS sees it: `Catalog`, `Authenticode`
/// (embedded) or `None`.
pub fn sig_kind_vs_ps(embedded: Option<&str>, catalog: Option<&str>, os: Option<&str>) -> Kind {
    let listed = catalog.is_some_and(|c| c.starts_with("listed"));
    match os {
        None => Kind::OsAbsent,
        Some("Catalog") => match catalog {
            None | Some("not_checked") => Kind::FileidUnknown,
            _ if listed => Kind::Agree,
            _ => Kind::Mismatch,
        },
        Some("Authenticode") => match embedded {
            None | Some("not_checked") => Kind::FileidUnknown,
            Some("unsigned") => Kind::Mismatch,
            Some(_) => Kind::Agree,
        },
        Some(_) => match (embedded, catalog) {
            (Some("unsigned"), Some("not_listed")) => Kind::Agree,
            (Some("unsigned") | Some("not_checked") | None, _) if !listed => Kind::FileidUnknown,
            _ => Kind::Mismatch,
        },
    }
}

/// Check an actual signed Store framework archive against the OS package APIs.
pub fn package_matches(fid: Option<&Value>, os: Option<&Value>) -> bool {
    text(fid, "/signing_state/value/state").as_deref() == Some("trusted")
        && text(fid, "/package/value/pfn")
            .zip(text(os, "/pfn"))
            .is_some_and(|(a, b)| a == b)
        && fid
            .and_then(|f| f.pointer("/package/value/signature_valid"))
            .and_then(Value::as_bool)
            == Some(true)
        && os
            .and_then(|v| v.get("package_verified"))
            .and_then(Value::as_bool)
            == Some(true)
}

/// The installed CLI must identify the OS editor, even when a missing answer
/// would only be informational for other files in the corpus (#55, #331).
pub fn notepad(
    fid: Option<&Value>,
    os: Option<&Value>,
    anchored: bool,
) -> Result<(), &'static str> {
    for alg in ["sha1", "sha256"] {
        let actual = text(fid, &format!("/hashes/value/authenticode/value/{alg}"));
        let expected = text(os, &format!("/ci/auth_{alg}"));
        if !actual
            .zip(expected)
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(&b))
        {
            return Err("missing or different Authenticode hash");
        }
    }
    let original =
        text(fid, "/pe/value/version/original_file_name").ok_or("missing editor original name")?;
    let os_name = text(os, "/original").ok_or("no OS editor original name")?;
    if !original.eq_ignore_ascii_case(&os_original(&os_name, Some(&original))) {
        return Err("different editor original name");
    }
    for (property, source) in [
        ("file_version_quad", "/file_ver"),
        ("product_version_quad", "/prod_ver"),
    ] {
        let actual = text(fid, &format!("/pe/value/version/{property}"));
        if !actual.zip(text(os, source)).is_some_and(|(a, b)| a == b) {
            return Err("missing or different editor version");
        }
    }
    let state = text(fid, "/signing_state/value/state").ok_or("missing editor signing state")?;
    if text(os, "/sig_status").as_deref() != Some("Valid") || (state == "trusted") != anchored {
        return Err("unexpected editor trust for the configured anchor set");
    }
    let thumb = text(os, "/signer_thumb").ok_or("no OS signer thumbprint")?;
    let (list, leaf, status, verified) = match text(os, "/sig_type").as_deref() {
        Some("Catalog") => (
            "/catalog_matches/value",
            "/signer/sha1_thumbprint",
            "/trusted",
            json!(anchored),
        ),
        Some("Authenticode") => (
            "/signatures/value",
            "/chain/leaf/sha1_thumbprint",
            "/status",
            json!("valid"),
        ),
        _ => return Err("no OS signature source"),
    };
    if fid
        .and_then(|v| v.pointer(list))
        .and_then(Value::as_array)
        .is_some_and(|matches| {
            matches.iter().any(|m| {
                m.pointer(status) == Some(&verified)
                    && text(Some(m), leaf).is_some_and(|s| s.eq_ignore_ascii_case(&thumb))
            })
        })
    {
        Ok(())
    } else {
        Err("no matching verified signer from the OS signature source")
    }
}

/// Compares one file. `fid` is its `pal fileid inspect` record, `ps` the
/// OS reference script's line, `osq` osquery's rows merged.
pub fn file(t: &mut Tally, path: &str, fid: &Value, ps: Option<&Value>, osq: Option<&Value>) {
    let f = Some(fid);
    let mut cmp =
        |field: Field, a: Option<String>, b: Option<String>, eq: fn(&str, &str) -> bool| {
            let kind = values(a.as_deref(), b.as_deref(), eq);
            t.add(field, kind, path, || format!("fileid {a:?}, OS {b:?}"));
        };

    // Hashes and size.
    if osq.is_some() {
        cmp(SIZE_OSQ, text(f, "/size/value"), text(osq, "/size"), same);
    }
    if ps.is_some() {
        cmp(
            SHA256_PS,
            text(f, "/hashes/value/sha256"),
            text(ps, "/sha256").map(|s| s.to_ascii_lowercase()),
            same,
        );
        for (name, field) in [
            ("md5", MD5_PS),
            ("sha384", SHA384_PS),
            ("sha512", SHA512_PS),
        ] {
            if ps.is_some_and(|r| r.get(name).is_some()) {
                cmp(
                    field,
                    text(f, &format!("/hashes/value/{name}")),
                    text(ps, &format!("/{name}")).map(|s| s.to_ascii_lowercase()),
                    same,
                );
            }
        }
        cmp(
            SHA1_PS,
            text(f, "/hashes/value/sha1"),
            text(ps, "/sha1").map(|s| s.to_ascii_lowercase()),
            same,
        );
    }
    if osq.is_some() {
        cmp(
            SHA256_OSQ,
            text(f, "/hashes/value/sha256"),
            text(osq, "/sha256").map(|s| s.to_ascii_lowercase()),
            same,
        );
        cmp(
            SHA1_OSQ,
            text(f, "/hashes/value/sha1"),
            text(osq, "/sha1").map(|s| s.to_ascii_lowercase()),
            same,
        );
        cmp(
            MD5_OSQ,
            text(f, "/hashes/value/md5"),
            text(osq, "/md5").map(|s| s.to_ascii_lowercase()),
            same,
        );
    }

    // Authenticode and page hashes, from the policy cmdlets (PE files only).
    if ps.is_some_and(|p| p.pointer("/ci").is_some_and(Value::is_object)) {
        let auth = "/hashes/value/authenticode/value";
        for (field, fk, ok) in [
            (AUTH_SHA256, "sha256", "auth_sha256"),
            (AUTH_SHA1, "sha1", "auth_sha1"),
            (PAGE_SHA256, "page_sha256", "page_sha256"),
            (PAGE_SHA1, "page_sha1", "page_sha1"),
        ] {
            let os = text(ps, &format!("/ci/{ok}")).map(|s| s.to_ascii_lowercase());
            cmp(field, text(f, &format!("{auth}/{fk}")), os, same);
        }
    }

    // The version resource.
    let v = "/pe/value/version";
    let base_version = ps
        .and_then(|p| p.get("base_version"))
        .filter(|v| v.is_object());
    if ps.is_some() {
        for (field, property, reference) in [
            (FILE_VERSION_PS, "file_version_quad", "/file_ver"),
            (PRODUCT_VERSION_PS, "product_version_quad", "/prod_ver"),
        ] {
            let actual = text(f, &format!("{v}/{property}"));
            let expected = os_quad(ps, reference, actual.as_deref());
            let kind = if actual.is_some() && ps.is_some_and(|r| r["has_fixed_version"] == false) {
                Kind::Mismatch
            } else {
                values(actual.as_deref(), expected.as_deref(), same)
            };
            t.add(field, kind, path, || {
                format!("fileid {actual:?}, OS {expected:?}")
            });
        }
        let fid_orig = text(f, &format!("{v}/original_file_name"));
        let os_orig = text(ps, "/original").map(|o| os_original(&o, fid_orig.as_deref()));
        strings(
            t,
            path,
            ORIGINAL_PS,
            fid_orig,
            os_orig,
            base_version.and_then(|b| b.get("original")),
            true,
        );
        for (field, fk, ok) in [
            (COMPANY_PS, "company_name", "company"),
            (PRODUCT_PS, "product_name", "product"),
            (DESCRIPTION_PS, "file_description", "description"),
            (INTERNAL_PS, "internal_name", "internal"),
        ] {
            strings(
                t,
                path,
                field,
                text(f, &format!("{v}/{fk}")),
                text(ps, &format!("/{ok}")),
                base_version.and_then(|b| b.get(ok)),
                false,
            );
        }
    }
    if osq.is_some() {
        let mut cmp = |field: Field, a: Option<String>, b: Option<String>| {
            let kind = versions_osq(a.as_deref(), b.as_deref());
            t.add(field, kind, path, || format!("fileid {a:?}, OS {b:?}"));
        };
        for (field, property, reference) in [
            (FILE_VERSION_OSQ, "file_version_quad", "/file_version"),
            (
                PRODUCT_VERSION_OSQ,
                "product_version_quad",
                "/product_version",
            ),
        ] {
            let actual = text(f, &format!("{v}/{property}"));
            let expected = os_quad(osq, reference, actual.as_deref());
            cmp(field, actual, expected);
        }
        let fid_orig = text(f, &format!("{v}/original_file_name"));
        let os_orig = text(osq, "/original_filename").map(|o| os_original(&o, fid_orig.as_deref()));
        strings(
            t,
            path,
            ORIGINAL_OSQ,
            fid_orig,
            os_orig,
            base_version.and_then(|b| b.get("original")),
            true,
        );
    }

    // Signatures.
    let state = text(f, "/signing_state/value/state");
    let embedded = text(f, "/signing_state/value/embedded");
    let catalog = text(f, "/signing_state/value/catalog");
    // Get-AuthenticodeSignature and osquery both name a catalog's signer
    // first when a catalog lists the file, even when it also carries an
    // embedded signature. Where palisade-fileid found no catalog listing
    // it cannot name that signer. Thumbprints and serials record the
    // missing value, and the separate native TBS comparison fails.
    let os_catalog_unseen = ps.and_then(|p| p.get("sig_type")).and_then(Value::as_str)
        == Some("Catalog")
        && !catalog.as_deref().is_some_and(|c| c.starts_with("listed"));
    let detail = || format!("fileid {state:?} (embedded {embedded:?}, catalog {catalog:?})");
    if let Some(ps) = ps {
        let status = text(Some(ps), "/sig_status");
        let kind = text(Some(ps), "/sig_type");
        let k = signing_vs_ps(state.as_deref(), status.as_deref());
        t.add(SIGNING_PS, k, path, || {
            format!("{}, OS {status:?} {kind:?}", detail())
        });
        *t.signing_matrix
            .entry(format!(
                "{} {}",
                status.as_deref().unwrap_or("-"),
                kind.as_deref().unwrap_or("-")
            ))
            .or_default()
            .entry(state.clone().unwrap_or_else(|| "-".to_owned()))
            .or_default() += 1;
        let k = embedded_vs_ps(embedded.as_deref(), status.as_deref(), kind.as_deref());
        t.add(EMBEDDED_PS, k, path, || {
            format!("{}, OS {status:?} {kind:?}", detail())
        });
        let k = sig_kind_vs_ps(embedded.as_deref(), catalog.as_deref(), kind.as_deref());
        t.add(SIG_KIND_PS, k, path, || {
            format!("{}, OS {kind:?}", detail())
        });
        if let Some(code) = ps.get("signtool").filter(|c| !c.is_null()) {
            let k = signing_vs_signtool(state.as_deref(), code.as_i64());
            t.add(SIGNING_SIGNTOOL, k, path, || {
                format!("{}, signtool exit {code}", detail())
            });
        }
        let os_thumb = text(Some(ps), "/signer_thumb").map(|s| s.to_ascii_lowercase());
        if let Some(expected) = text(Some(ps), "/signer_tbs") {
            // Compare only the certificate selected by the OS, which may be
            // the catalog signer of a file that also has an embedded signature.
            let actual = signer_certificates(fid)
                .filter(|c| {
                    text(Some(c), "/sha1_thumbprint").is_some_and(|s| {
                        os_thumb.as_ref().is_some_and(|t| s.eq_ignore_ascii_case(t))
                    })
                })
                .find_map(|cert| text(Some(cert), "/tbs_hash"));
            let k = values(
                actual.as_deref(),
                Some(&expected),
                str::eq_ignore_ascii_case,
            );
            t.add(SIGNER_TBS, k, path, || {
                format!("fileid {actual:?}, OS {expected}")
            });
        }
        let seen = signers(fid);
        let k = match (&os_thumb, seen.is_empty()) {
            (None, true) => Kind::BothAbsent,
            (None, false) => Kind::OsAbsent,
            (Some(_), true) => Kind::FileidUnknown,
            (Some(th), false) if seen.iter().any(|s| &s.0 == th) => Kind::Agree,
            (Some(_), false) if os_catalog_unseen => Kind::FileidUnknown,
            (Some(_), false) => Kind::Mismatch,
        };
        t.add(SIGNER_THUMB_PS, k, path, || {
            format!(
                "fileid {:?}, OS {os_thumb:?}",
                seen.iter().map(|s| &s.0).collect::<Vec<_>>()
            )
        });
    }
    if let Some(osq) = osq {
        let result = text(Some(osq), "/result");
        let source = text(f, "/signing_state/value/signer/source");
        let k = signing_vs_osquery(state.as_deref(), source.as_deref(), result.as_deref());
        t.add(SIGNING_OSQ, k, path, || {
            format!("{}, osquery {result:?}", detail())
        });
        let seen = signers(fid);
        for (field, os, pick) in [
            (
                SIGNER_CN_OSQ,
                text(Some(osq), "/subject_name").map(|s| s.to_ascii_lowercase()),
                1,
            ),
            (
                SIGNER_SERIAL_OSQ,
                text(Some(osq), "/serial_number").map(|s| serial(&s)),
                2,
            ),
        ] {
            let mine: Vec<String> = seen
                .iter()
                .map(|s| if pick == 1 { s.1.clone() } else { serial(&s.2) })
                .filter(|s| !s.is_empty())
                .collect();
            let k = match (&os, mine.is_empty()) {
                (None, true) => Kind::BothAbsent,
                (None, false) => Kind::OsAbsent,
                (Some(_), true) => Kind::FileidUnknown,
                (Some(o), false) if mine.contains(o) => Kind::Agree,
                (Some(_), false) if os_catalog_unseen => Kind::FileidUnknown,
                (Some(_), false) => Kind::Mismatch,
            };
            t.add(field, k, path, || format!("fileid {mine:?}, OS {os:?}"));
        }
    }

    // Windows Installer properties.
    if let Some(msi) = ps.and_then(|p| p.get("msi")).filter(|m| m.is_object()) {
        let m = Some(msi);
        let i = "/installer/value";
        let mut cmp = |field: Field, fk: &str, ok: &str, eq: fn(&str, &str) -> bool| {
            let a = text(f, &format!("{i}/{fk}"));
            let b = text(m, &format!("/{ok}"));
            let kind = values(a.as_deref(), b.as_deref(), eq);
            t.add(field, kind, path, || format!("fileid {a:?}, OS {b:?}"));
        };
        cmp(MSI_PACKAGE_CODE, "package_code", "PackageCode", same_guid);
        cmp(MSI_PRODUCT_CODE, "product_code", "ProductCode", same_guid);
        cmp(MSI_UPGRADE_CODE, "upgrade_code", "UpgradeCode", same_guid);
        cmp(MSI_VERSION, "product_version", "ProductVersion", same);
        cmp(MSI_MANUFACTURER, "manufacturer", "Manufacturer", same);
        cmp(MSI_PRODUCT_NAME, "product_name", "ProductName", same);
    }
}

/// Credit a satellite difference only if the same native API agrees with
/// fileid on a byte-identical copy isolated from language satellites.
fn strings(
    t: &mut Tally,
    path: &str,
    field: Field,
    fid: Option<String>,
    os: Option<String>,
    base: Option<&Value>,
    file_name: bool,
) {
    let eq = if file_name { same_ci } else { same };
    let mut kind = values(fid.as_deref(), os.as_deref(), eq);
    if !matches!(kind, Kind::Agree | Kind::BothAbsent)
        && let Some(base) = base
    {
        let base = text(Some(base), "").map(|s| {
            if file_name {
                os_original(&s, fid.as_deref())
            } else {
                s
            }
        });
        let compared = values(fid.as_deref(), base.as_deref(), eq);
        kind = match compared {
            Kind::Agree | Kind::BothAbsent => Kind::MuiResource,
            Kind::OsAbsent => Kind::Mismatch,
            other => other,
        };
    }
    t.add(field, kind, path, || format!("fileid {fid:?}, OS {os:?}"));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(state: &str, embedded: &str, catalog: &str) -> Value {
        json!({
            "size": {"status": "computed", "value": 3},
            "hashes": {"status": "computed", "value": {
                "sha256": "aa", "sha1": "bb", "md5": "cc",
                "authenticode": {"status": "computed", "value": {
                    "sha256": "a1", "sha1": "a2", "page_sha256": "p1", "page_sha1": "p2"
                }}
            }},
            "pe": {"status": "computed", "value": {"version": {
                "file_version_quad": "10.0.1.2", "product_version_quad": "10.0.1.2",
                "original_file_name": "NOTEPAD.EXE", "company_name": "Corp",
                "product_name": "OS", "file_description": "Editor", "internal_name": "Notepad"
            }}},
            "signing_state": {"status": "computed", "value": {
                "state": state, "embedded": embedded, "catalog": catalog
            }},
            "signatures": {"status": "computed", "value": [
                {"chain": {"leaf": {"sha1_thumbprint": "T1", "subject_cn": "Signer", "serial": "0033"}}}
            ]},
            "catalog_matches": {"status": "computed", "value": []},
        })
    }

    fn ps(status: &str, kind: &str) -> Value {
        json!({
            "sha256": "AA", "sha1": "BB",
            "sig_status": status, "sig_type": kind, "signer_thumb": "t1",
            "file_ver": "10.0.1.2", "prod_ver": "10.0.1.2",
            "original": "notepad.exe.mui", "company": "Corp", "product": "OS",
            "description": "Editor", "internal": "Notepad", "has_mui": false,
            "signtool": 0,
            "ci": {"auth_sha256": "A1", "auth_sha1": "a2", "page_sha256": "p1", "page_sha1": "p2"}
        })
    }

    fn osq(result: &str) -> Value {
        json!({
            "size": "3", "sha256": "aa", "sha1": "bb", "md5": "cc",
            "file_version": "10.0.1.2", "product_version": "10.0.1.2",
            "original_filename": "NOTEPAD.EXE", "result": result,
            "subject_name": "Signer", "serial_number": "33"
        })
    }

    fn kind(t: &Tally, field: Field) -> Vec<Kind> {
        t.counts[&field].keys().copied().collect()
    }

    #[test]
    fn a_file_that_agrees_everywhere_has_no_failure() {
        let mut t = Tally::default();
        let fid = record("trusted", "valid", "not_listed");
        file(
            &mut t,
            "c:\\x.exe",
            &fid,
            Some(&ps("Valid", "Authenticode")),
            Some(&osq("trusted")),
        );
        assert_eq!(t.failures(), 0, "{}", t.report());
        for (field, kinds) in &t.counts {
            assert_eq!(
                kinds.keys().copied().collect::<Vec<_>>(),
                [Kind::Agree],
                "{}",
                field.name
            );
        }
        assert_eq!(t.signing_matrix["Valid Authenticode"]["trusted"], 1);
    }

    #[test]
    fn trusting_what_the_os_rejects_fails() {
        let mut t = Tally::default();
        let fid = record("trusted", "valid", "not_listed");
        file(
            &mut t,
            "c:\\x.exe",
            &fid,
            Some(&ps("HashMismatch", "Authenticode")),
            Some(&osq("invalid")),
        );
        assert_eq!(kind(&t, SIGNING_PS), [Kind::Permissive]);
        assert_eq!(kind(&t, SIGNING_OSQ), [Kind::Permissive]);
        assert_eq!(kind(&t, EMBEDDED_PS), [Kind::Permissive]);
        assert_eq!(t.failures(), 3);
        assert!(t.report().contains("fileid_more_permissive"));
    }

    #[test]
    fn rejecting_what_the_os_accepts_is_counted_not_failed() {
        let mut t = Tally::default();
        let fid = record("untrusted", "valid", "listed_untrusted");
        file(
            &mut t,
            "c:\\x.exe",
            &fid,
            Some(&ps("Valid", "Catalog")),
            Some(&osq("trusted")),
        );
        assert_eq!(kind(&t, SIGNING_PS), [Kind::Stricter]);
        assert_eq!(kind(&t, SIGNING_OSQ), [Kind::Stricter]);
        assert_eq!(kind(&t, SIGNING_SIGNTOOL), [Kind::Stricter]);
        assert_eq!(kind(&t, EMBEDDED_PS), [Kind::OsAbsent]);
        assert_eq!(kind(&t, SIG_KIND_PS), [Kind::Agree]);
        let fid = record("unverified", "unsigned", "not_checked");
        file(
            &mut t,
            "c:\\y.exe",
            &fid,
            Some(&ps("Valid", "Catalog")),
            Some(&osq("trusted")),
        );
        assert_eq!(t.counts[&SIGNING_PS][&Kind::FileidUnknown], 1);
        assert_eq!(t.counts[&SIG_KIND_PS][&Kind::FileidUnknown], 1);
        assert_eq!(t.failures(), 0);
    }

    #[test]
    fn inconclusive_os_answers_do_not_fail() {
        assert_eq!(
            signing_vs_ps(Some("trusted"), Some("UnknownError")),
            Kind::OsInconclusive
        );
        assert_eq!(
            signing_vs_osquery(Some("trusted"), None, Some("untrusted")),
            Kind::OsInconclusive
        );
        assert_eq!(
            signing_vs_osquery(Some("trusted"), Some("catalog"), Some("missing")),
            Kind::OsInconclusive
        );
        assert_eq!(
            signing_vs_osquery(Some("trusted"), Some("embedded"), Some("missing")),
            Kind::Permissive
        );
        assert_eq!(
            signing_vs_signtool(Some("trusted"), Some(1)),
            Kind::OsInconclusive
        );
        assert_eq!(
            signing_vs_ps(Some("trusted"), Some("NotTrusted")),
            Kind::Permissive
        );
        assert_eq!(
            signing_vs_ps(Some("unsigned"), Some("NotSigned")),
            Kind::Agree
        );
        assert_eq!(
            signing_vs_ps(Some("invalid"), Some("NotSigned")),
            Kind::Mismatch
        );
        assert_eq!(signing_vs_ps(None, Some("Valid")), Kind::FileidUnknown);
        assert_eq!(signing_vs_ps(Some("trusted"), None), Kind::OsAbsent);
        assert_eq!(signing_vs_signtool(Some("untrusted"), Some(1)), Kind::Agree);
        assert_eq!(signing_vs_signtool(Some("trusted"), None), Kind::OsAbsent);
        assert_eq!(
            embedded_vs_ps(Some("invalid"), Some("Valid"), Some("Authenticode")),
            Kind::Stricter
        );
        assert_eq!(
            embedded_vs_ps(Some("unsigned"), Some("Valid"), Some("Authenticode")),
            Kind::Mismatch
        );
        assert_eq!(
            embedded_vs_ps(Some("valid"), Some("NotTrusted"), Some("Authenticode")),
            Kind::OsInconclusive
        );
        assert_eq!(
            embedded_vs_ps(Some("not_checked"), Some("Valid"), None),
            Kind::FileidUnknown
        );
    }

    #[test]
    fn signature_kinds() {
        assert_eq!(
            sig_kind_vs_ps(Some("unsigned"), Some("not_listed"), Some("None")),
            Kind::Agree
        );
        assert_eq!(
            sig_kind_vs_ps(Some("unsigned"), Some("not_checked"), Some("None")),
            Kind::FileidUnknown
        );
        assert_eq!(
            sig_kind_vs_ps(Some("valid"), Some("not_listed"), Some("None")),
            Kind::Mismatch
        );
        assert_eq!(
            sig_kind_vs_ps(Some("unsigned"), Some("not_listed"), Some("Catalog")),
            Kind::Mismatch
        );
        assert_eq!(
            sig_kind_vs_ps(Some("unsigned"), Some("not_listed"), Some("Authenticode")),
            Kind::Mismatch
        );
        assert_eq!(sig_kind_vs_ps(None, None, None), Kind::OsAbsent);
    }

    #[test]
    fn a_hash_or_version_mismatch_fails_and_a_string_on_a_mui_file_does_not() {
        let mut t = Tally::default();
        let fid = record("trusted", "valid", "not_listed");
        let mut os = ps("Valid", "Authenticode");
        os["sha256"] = json!("ff");
        os["file_ver"] = json!("10.0.1.3");
        os["company"] = json!("Other");
        os["has_mui"] = json!(true);
        os["base_version"] = json!({"company": "Corp"});
        file(&mut t, "c:\\x.exe", &fid, Some(&os), None);
        assert_eq!(kind(&t, SHA256_PS), [Kind::Mismatch]);
        assert_eq!(kind(&t, FILE_VERSION_PS), [Kind::Mismatch]);
        assert_eq!(kind(&t, COMPANY_PS), [Kind::MuiResource]);
        assert_eq!(t.failures(), 2);
        // The file's own string must match when the OS read no satellite.
        let mut t = Tally::default();
        os["sha256"] = json!("aa");
        os["file_ver"] = json!("0.0.0.0");
        os["base_version"] = Value::Null;
        file(&mut t, "c:\\x.exe", &fid, Some(&os), None);
        assert_eq!(kind(&t, COMPANY_PS), [Kind::Mismatch]);
        assert_eq!(kind(&t, FILE_VERSION_PS), [Kind::Mismatch]);
        assert_eq!(t.failures(), 2);
    }

    #[test]
    fn native_fixed_block_distinguishes_missing_and_zero_versions() {
        let mut fid = record("trusted", "valid", "not_listed");
        let mut os = ps("Valid", "Authenticode");
        os["file_ver"] = json!("0.0.0.0");
        for (available, actual, expected) in [
            (true, Value::Null, Kind::FileidUnknown),
            (true, json!("0.0.0.0"), Kind::Agree),
            (true, json!("9.0.0.0"), Kind::Mismatch),
            (false, Value::Null, Kind::BothAbsent),
            (false, json!("0.0.0.0"), Kind::Mismatch),
        ] {
            os["has_fixed_version"] = json!(available);
            fid["pe"]["value"]["version"]["file_version_quad"] = actual;
            let mut tally = Tally::default();
            file(&mut tally, "example.dll", &fid, Some(&os), None);
            assert_eq!(kind(&tally, FILE_VERSION_PS), [expected]);
        }
    }

    #[test]
    fn normalisation() {
        assert_eq!(
            os_original("NOTEPAD.EXE.MUI", Some("NOTEPAD.EXE")),
            "NOTEPAD.EXE"
        );
        assert_eq!(os_original("x.dll.mui", Some("x.dll.mui")), "x.dll.mui");
        assert_eq!(os_original("mui", None), "mui");
        assert!(same_guid("{ABC-1}", "abc-1"));
        assert_eq!(serial("00A1"), "a1");
        assert_eq!(serial("00"), "00");
        let zero = json!({"v": "0.0.0.0"});
        assert_eq!(os_quad(Some(&zero), "/v", None), None);
        assert_eq!(
            os_quad(Some(&zero), "/v", Some("1.0.0.0")),
            Some("0.0.0.0".into())
        );
        assert_eq!(text(Some(&json!({"v": 12})), "/v").as_deref(), Some("12"));
        assert_eq!(text(Some(&json!({"v": "  "})), "/v"), None);
        assert_eq!(values(None, None, same), Kind::BothAbsent);
    }

    #[test]
    fn installer_properties() {
        let mut t = Tally::default();
        let fid = json!({"installer": {"status": "computed", "value": {
            "product_code": "{AB-CD}", "upgrade_code": "{EF}", "product_version": "1.2.3",
            "manufacturer": "Corp", "product_name": "Thing"
        }}});
        let os = json!({"msi": {"ProductCode": "{ab-cd}", "UpgradeCode": "{EF}",
            "ProductVersion": "1.2.4", "Manufacturer": "Corp", "ProductName": null}});
        file(&mut t, "c:\\x.msi", &fid, Some(&os), None);
        assert_eq!(kind(&t, MSI_PRODUCT_CODE), [Kind::Agree]);
        assert_eq!(kind(&t, MSI_VERSION), [Kind::Mismatch]);
        assert_eq!(kind(&t, MSI_PRODUCT_NAME), [Kind::OsAbsent]);
        assert_eq!(t.failures(), 1);
        let j = t.counts_json();
        assert_eq!(j[MSI_VERSION.name]["mismatch"], 1);
    }

    #[test]
    fn osquery_compatibility_version_is_not_a_mismatch() {
        let mut t = Tally::default();
        let mut fid = record("trusted", "valid", "not_listed");
        fid["pe"]["value"]["version"]["file_version_quad"] = json!("10.0.26100.9818");
        let mut q = osq("trusted");
        q["file_version"] = json!("6.2.26100.9818");
        file(&mut t, "c:\\arp.exe", &fid, None, Some(&q));
        assert_eq!(kind(&t, FILE_VERSION_OSQ), [Kind::OsCompatVersion]);
        assert_eq!(t.failures(), 0);
        // Any other difference still fails.
        for other in ["6.2.26100.9817", "6.3.26100.9818", "10.0.26100.9817"] {
            assert_eq!(
                versions_osq(Some("10.0.26100.9818"), Some(other)),
                Kind::Mismatch,
                "{other}"
            );
        }
        assert_eq!(
            versions_osq(Some("6.1.7601.1"), Some("6.2.7601.1")),
            Kind::Mismatch
        );
        assert_eq!(versions_osq(Some("x"), Some("6.2.1.2")), Kind::Mismatch);
        assert_eq!(versions_osq(Some("6.2.1.2"), Some("6.2.1.2")), Kind::Agree);
    }

    #[test]
    fn a_catalog_signer_fileid_did_not_look_up_is_unknown() {
        let mut t = Tally::default();
        // A signed script also listed in a catalog: palisade-fileid names
        // the embedded signer, the OS the catalog's.
        let fid = record("trusted", "valid", "not_checked");
        let mut os = ps("Valid", "Catalog");
        os["signer_thumb"] = json!("catalog-signer");
        let mut q = osq("trusted");
        q["serial_number"] = json!("99");
        file(&mut t, "c:\\x.psm1", &fid, Some(&os), Some(&q));
        assert_eq!(kind(&t, SIGNER_THUMB_PS), [Kind::FileidUnknown]);
        assert_eq!(kind(&t, SIGNER_SERIAL_OSQ), [Kind::FileidUnknown]);
        // Where palisade-fileid matched the catalog too, a different signer
        // is a mismatch.
        let mut t = Tally::default();
        let fid = record("trusted", "valid", "listed_trusted");
        file(&mut t, "c:\\x.dll", &fid, Some(&os), Some(&q));
        assert_eq!(kind(&t, SIGNER_THUMB_PS), [Kind::Mismatch]);
        assert_eq!(kind(&t, SIGNER_SERIAL_OSQ), [Kind::Mismatch]);
    }

    #[test]
    fn tbs_is_checked_for_the_os_certificate() {
        let mut fid = record("trusted", "valid", "not_listed");
        fid["signatures"]["value"][0]["chain"]["leaf"]["tbs_hash"] = json!("ab");
        let mut os = ps("Valid", "Authenticode");
        os["signer_tbs"] = json!("AB");
        let mut t = Tally::default();
        file(&mut t, "x", &fid, Some(&os), None);
        assert_eq!(kind(&t, SIGNER_TBS), [Kind::Agree]);
        // A missing OS-selected signer must also fail parity.
        let mut missing = Tally::default();
        let mut other = os.clone();
        other["signer_thumb"] = json!("different");
        file(&mut missing, "x", &fid, Some(&other), None);
        assert_eq!(missing.failures(), 1);
        os["signer_tbs"] = json!("ff");
        file(&mut t, "x", &fid, Some(&os), None);
        assert_eq!(t.failures(), 1);
    }

    #[test]
    fn store_package_requires_family_and_verified_signature() {
        let mut fid = json!({"package":{"value":{"pfn":"Example_id","signature_valid":true}},"signing_state":{"value":{"state":"trusted"}}});
        let mut os = json!({"pfn":"Example_id","package_verified":true});
        assert!(package_matches(Some(&fid), Some(&os)));
        fid["signing_state"]["value"]["state"] = json!("untrusted");
        assert!(!package_matches(Some(&fid), Some(&os)));
        fid["signing_state"]["value"]["state"] = json!("trusted");
        os["package_verified"] = json!(false);
        assert!(!package_matches(Some(&fid), Some(&os)));
        assert!(!package_matches(Some(&fid), None));
    }

    #[test]
    fn editor_requires_hashes_and_the_os_selected_signer() {
        let mut fid = record("trusted", "valid", "listed_trusted");
        let os = ps("Valid", "Catalog");
        // The embedded signer matches, but cannot stand in for a catalog.
        assert!(notepad(Some(&fid), Some(&os), true).is_err());
        fid["catalog_matches"]["value"] =
            json!([{"trusted": true, "signer": {"sha1_thumbprint": "T1"}}]);
        assert_eq!(notepad(Some(&fid), Some(&os), true), Ok(()));
        assert!(notepad(Some(&fid), None, true).is_err());
        assert!(notepad(Some(&fid), Some(&os), false).is_err());
        fid["signing_state"]["value"]["state"] = json!("untrusted");
        fid["catalog_matches"]["value"][0]["trusted"] = json!(false);
        assert_eq!(notepad(Some(&fid), Some(&os), false), Ok(()));
        assert!(notepad(Some(&fid), Some(&os), true).is_err());
        fid["pe"]["value"]["version"]["file_version_quad"] = json!("0.0.0.0");
        assert!(notepad(Some(&fid), Some(&os), false).is_err());
        let mut missing = os;
        missing["ci"]["auth_sha1"] = Value::Null;
        assert!(notepad(Some(&fid), Some(&missing), true).is_err());
    }

    #[test]
    fn signer_identity() {
        let mut t = Tally::default();
        let fid = record("trusted", "valid", "not_listed");
        let mut os = ps("Valid", "Authenticode");
        os["signer_thumb"] = json!("other");
        let mut q = osq("trusted");
        q["serial_number"] = json!("99");
        file(&mut t, "c:\\x.exe", &fid, Some(&os), Some(&q));
        assert_eq!(kind(&t, SIGNER_THUMB_PS), [Kind::Mismatch]);
        assert_eq!(kind(&t, SIGNER_CN_OSQ), [Kind::Agree]);
        assert_eq!(kind(&t, SIGNER_SERIAL_OSQ), [Kind::Mismatch]);
        // Not gated: palisade-fileid may name the embedded signer where
        // the OS names the catalog's.
        assert_eq!(t.failures(), 0);
    }
}
