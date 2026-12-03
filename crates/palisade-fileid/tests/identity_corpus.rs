//! File identity corpus (#55): every entry of `fixtures/identity/manifest.yaml`
//! is identified and checked against its expected values.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

mod common;
mod corpus;
#[path = "fixtures/identity/signed.rs"]
mod signed;
#[path = "fixtures/identity/synthetic.rs"]
mod synthetic;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use palisade_fileid::authenticode::{
    CertSummary, CertificateMatch, Crl, DigestAlgorithm, KeyAlgorithm, RevocationFailure,
    RevocationMode, RevocationReason, RevocationSet, RevocationSource, RevokedCertificate,
    SignerIssue, TrustConfig, ValidityPolicy, VerificationError,
};
use palisade_fileid::catalog::{
    CatalogSource, CatalogStore, CatalogStoreBuilder, StoreLimits, ValidityOptions,
};
use palisade_fileid::fsctx::{KnownFolders, normalize_win32};
use palisade_fileid::hash::{AlgorithmSet, Digest, HashAlgorithm, hash_bytes};
use palisade_fileid::identity::{
    EmbeddedState, ExpectedSigner, Field, FileIdentity, IdentityContext, MasqueradeReason,
    ProtectedList, ProtectedVendor, RuleLevel, SigningStateKind, Tier, Tiers, TrustSource,
    identify, identify_bytes, masquerade, recommend,
};
use synthetic::corpus_files;
use yaml_rust2::{Yaml, YamlLoader};

const CORPUS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/identity");
const NOW: i64 = 1_795_564_800; // 2026-11-25T00:00:00Z
const FIXTURE_NOW: i64 = 1_798_761_600; // 2027-01-01T00:00:00Z

fn fixture_set_file(set: &str, name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{set}/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn generated_files() -> BTreeMap<&'static str, Vec<u8>> {
    signed::generated(&corpus_files())
}

fn generated(name: &str) -> Vec<u8> {
    generated_files()
        .remove(name)
        .unwrap_or_else(|| panic!("no generated file {name}"))
}

fn corpus_ca() -> Vec<u8> {
    generated("ca.der")
}
fn signed_powershell() -> Vec<u8> {
    generated("signed-powershell.exe")
}
fn id_all(bytes: &[u8], name: &str, ctx: &IdentityContext<'_>) -> FileIdentity {
    identify_bytes(bytes, Some(name), Tiers::ALL, ctx)
}
fn is_publisher_level(level: RuleLevel) -> bool {
    matches!(
        level,
        RuleLevel::Publisher | RuleLevel::PublisherProduct | RuleLevel::FilePublisher
    )
}
fn reason_kinds(id: &FileIdentity) -> Vec<String> {
    id.masquerade
        .reasons
        .iter()
        .map(|r| {
            serde_json::to_value(r).unwrap()["kind"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

fn env_dir(var: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(var).unwrap_or_else(|| panic!("set {var}")))
}

fn write_files<K: AsRef<str>>(
    dir: &Path,
    items: impl IntoIterator<Item = (K, Vec<u8>)>,
    ext: &str,
) {
    std::fs::create_dir_all(dir).unwrap();
    for (name, bytes) in items {
        std::fs::write(dir.join(format!("{}{ext}", name.as_ref())), bytes).unwrap();
    }
}

#[test]
#[ignore = "writes files; run by fixtures/identity/generate.sh"]
fn write_corpus_files() {
    let dir = env_dir("PALISADE_CORPUS_OUT");
    write_files(&dir.join("unsigned"), corpus_files(), ".bin");
    write_files(&dir, generated_files(), "");
}

#[test]
#[ignore = "writes files; run by fixtures/identity/generate.sh"]
fn write_corpus_unsigned() {
    write_files(&env_dir("PALISADE_CORPUS_OUT"), corpus_files(), ".bin");
}

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_identity_fuzz_seeds() {
    let dir = env_dir("PALISADE_FUZZ_SEED_DIR");
    std::fs::create_dir_all(&dir).unwrap();
    let mut seeds: Vec<(String, Vec<u8>)> = corpus_files()
        .into_iter()
        .map(|(n, b)| (format!("{n}.exe"), b))
        .collect();
    for e in manifest().into_iter().filter(|e| e.source == "generated") {
        seeds.push((
            e.path_as.unwrap_or_else(|| e.file.clone()),
            generated(&e.file),
        ));
    }
    for (i, (name, bytes)) in seeds.into_iter().enumerate() {
        let mut seed = name.into_bytes();
        seed.truncate(64);
        seed.push(0);
        seed.extend(bytes);
        std::fs::write(dir.join(format!("seed-{i:02}")), seed).unwrap();
    }
}

#[derive(Debug)]
struct Entry {
    id: String,
    file: String,
    source: String,
    generator: String,
    context: String,
    path_as: Option<String>,
    requires: Option<String>,
    expected: BTreeMap<String, Yaml>,
}

fn str_of(y: &Yaml, key: &str, id: &str) -> String {
    y[key]
        .as_str()
        .unwrap_or_else(|| panic!("{id}: `{key}` must be a string"))
        .to_owned()
}

fn manifest() -> Vec<Entry> {
    let text = std::fs::read_to_string(format!("{CORPUS}/manifest.yaml")).unwrap();
    let list = YamlLoader::load_from_str(&text).unwrap()[0]
        .as_vec()
        .expect("the manifest is a list")
        .clone();
    let known = [
        "id",
        "file",
        "source",
        "licence",
        "generator",
        "description",
        "context",
        "path_as",
        "requires",
        "expected",
    ];
    let mut ids = BTreeSet::new();
    list.iter()
        .map(|e| {
            let id = str_of(e, "id", "?");
            assert!(ids.insert(id.clone()), "duplicate id {id}");
            for key in ["licence", "description"] {
                assert!(
                    e[key].as_str().is_some_and(|s| !s.is_empty()),
                    "{id}: `{key}` is required"
                );
            }
            for k in e.as_hash().unwrap().keys() {
                assert!(
                    known.contains(&k.as_str().unwrap()),
                    "{id}: unknown key `{}`",
                    k.as_str().unwrap()
                );
            }
            let expected = e["expected"]
                .as_hash()
                .unwrap_or_else(|| panic!("{id}: `expected` is required"))
                .iter()
                .map(|(k, v)| (k.as_str().unwrap().to_owned(), v.clone()))
                .collect();
            Entry {
                file: str_of(e, "file", &id),
                source: str_of(e, "source", &id),
                generator: str_of(e, "generator", &id),
                context: e["context"].as_str().unwrap_or("default").to_owned(),
                path_as: e["path_as"].as_str().map(str::to_owned),
                requires: e["requires"].as_str().map(str::to_owned),
                expected,
                id,
            }
        })
        .collect()
}

fn folders() -> KnownFolders {
    let p = |s: &str| normalize_win32(s).unwrap();
    KnownFolders {
        os_drive: vec![p(r"C:\")],
        windir: vec![p(r"C:\Windows")],
        system32: vec![p(r"C:\Windows\System32"), p(r"C:\Windows\SysWOW64")],
        program_files: vec![p(r"C:\Program Files"), p(r"C:\Program Files (x86)")],
        program_data: vec![p(r"C:\ProgramData")],
        user_profile: vec![p(r"C:\Users\alice")],
        app_data: vec![p(r"C:\Users\alice\AppData\Roaming")],
        local_app_data: vec![p(r"C:\Users\alice\AppData\Local")],
        temp: vec![p(r"C:\Users\alice\AppData\Local\Temp")],
    }
}

fn protected_list() -> ProtectedList {
    let mut list = ProtectedList::defaults();
    list.vendors = vec![
        ProtectedVendor {
            names: vec!["Example Org".to_owned()],
            signer: ExpectedSigner::Publisher("Palisade Corpus Vendor".to_owned()),
        },
        ProtectedVendor {
            names: vec!["Palisade Test OS".to_owned()],
            signer: ExpectedSigner::OsVendor,
        },
    ];
    list
}

struct Contexts {
    untrusted: TrustConfig,
    trusted: TrustConfig,
    fixture_roots: TrustConfig,
    catalogs: CatalogStore,
    revocation: RevocationSet,
    crl_revocation: RevocationSet,
    validity: ValidityPolicy,
    protected: ProtectedList,
    folders: KnownFolders,
}

impl Contexts {
    fn new() -> Self {
        let ca = corpus_ca();
        let mut trusted = TrustConfig::new();
        trusted.add_anchor("corpus-ca", &ca).unwrap();
        let root = CertSummary::from_der(&ca).unwrap();
        trusted
            .add_well_known_root(9, root.tbs_hash.as_deref().unwrap())
            .unwrap();
        let mut b = CatalogStoreBuilder::new(StoreLimits::default())
            .trust(CatalogSource::System, trusted.clone())
            .validity(ValidityOptions {
                policy: ValidityPolicy::default(),
                revocation: RevocationSet::new(),
                tsa_trust: trusted.clone(),
                now: NOW,
                clock_floor: None,
            });
        for name in ["corpus.cat", "expired.cat"] {
            let report = b.add_bytes(
                CatalogSource::System,
                Some(PathBuf::from(name)),
                &generated(name),
            );
            assert!(report.errors.is_empty(), "{name}: {report:?}");
        }
        let mut fixture_roots = TrustConfig::new();
        for set in ["script", "installer", "package"] {
            fixture_roots
                .add_anchor(format!("{set} test root"), &fixture_set_file(set, "ca.der"))
                .unwrap();
        }
        let mut crl_revocation = RevocationSet::new();
        crl_revocation
            .add_crl(Crl::from_der(&generated("ca-2025-2027.crl")).unwrap())
            .unwrap();
        Self {
            untrusted: TrustConfig::new(),
            trusted,
            fixture_roots,
            catalogs: b.build(),
            revocation: RevocationSet::new(),
            crl_revocation,
            validity: ValidityPolicy::default(),
            protected: protected_list(),
            folders: folders(),
        }
    }

    fn get(&self, name: &str) -> IdentityContext<'_> {
        let (trust, catalogs, rev, now) = match name {
            "default" => (&self.untrusted, None, &self.revocation, NOW),
            "trusted" => (&self.trusted, Some(&self.catalogs), &self.revocation, NOW),
            "fixture_roots" => (&self.fixture_roots, None, &self.revocation, FIXTURE_NOW),
            "fixture_untrusted" => (&self.untrusted, None, &self.revocation, FIXTURE_NOW),
            "trusted_crl" => (
                &self.trusted,
                Some(&self.catalogs),
                &self.crl_revocation,
                NOW,
            ),
            other => panic!("unknown context {other}"),
        };
        let mut ctx = IdentityContext::untrusted(now);
        ctx.code_trust = trust;
        ctx.tsa_trust = trust;
        ctx.catalogs = catalogs;
        ctx.revocation = rev;
        ctx.validity = &self.validity;
        ctx.protected = &self.protected;
        ctx.known_folders = Some(&self.folders);
        ctx
    }
}

fn identify_entry(e: &Entry, contexts: &Contexts) -> Option<FileIdentity> {
    match e.requires.as_deref() {
        None => {}
        Some("os-trust") if cfg!(feature = "os-trust") => {}
        Some("os-trust") => return None,
        Some(other) => panic!("{}: unknown requirement {other}", e.id),
    }
    let ctx = contexts.get(&e.context);
    let name = e.path_as.as_deref().unwrap_or(&e.file);
    match e.source.as_str() {
        "synthetic" => {
            let files = corpus_files();
            let bytes = files
                .get(e.generator.as_str())
                .unwrap_or_else(|| panic!("{}: no synthetic file {}", e.id, e.generator));
            Some(id_all(bytes, name, &ctx))
        }
        "generated" => Some(id_all(&generated(&e.file), name, &ctx)),
        "fixture" => {
            let (path, append) = match e.generator.split_once("+append") {
                Some((p, n)) => (p, n.parse::<usize>().expect("+appendN")),
                None => (e.generator.as_str(), 0),
            };
            let (set, file) = path
                .split_once('/')
                .unwrap_or_else(|| panic!("{}: generator is set/name", e.id));
            let mut bytes = fixture_set_file(set, file);
            bytes.extend(std::iter::repeat_n(0x41, append));
            Some(id_all(&bytes, name, &ctx))
        }
        "os" => {
            if !cfg!(windows) {
                return None;
            }
            match identify(Path::new(&e.generator), Tiers::ALL, &ctx) {
                Ok(id) => Some(id),
                Err(err) if std::env::var_os("CI").is_some() => panic!("{}: {err}", e.id),
                Err(_) => None,
            }
        }
        other => panic!("{}: unknown source {other}", e.id),
    }
}

fn yaml_text(y: &Yaml) -> String {
    match y {
        Yaml::String(s) | Yaml::Real(s) => s.clone(),
        Yaml::Integer(i) => i.to_string(),
        Yaml::Boolean(b) => b.to_string(),
        Yaml::Null => "null".to_owned(),
        other => format!("{other:?}"),
    }
}

fn opt(v: Option<String>) -> String {
    v.unwrap_or_else(|| "null".to_owned())
}

fn json_enum<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v).unwrap() {
        serde_json::Value::String(s) => s,
        other => other.to_string(),
    }
}

fn actual(id: &FileIdentity, key: &str) -> String {
    let h = id.hashes.computed();
    let a = h.and_then(|h| h.authenticode.computed());
    let v = id.version();
    let pe = id.pe.computed();
    let s = id.signing_state.computed();
    match key {
        "size" => opt(id.size.computed().map(ToString::to_string)),
        "sha256" => opt(h.and_then(|h| h.sha256.clone())),
        "sha1" => opt(h.and_then(|h| h.sha1.clone())),
        "md5" => opt(h.and_then(|h| h.md5.clone())),
        "empty" => opt(h.map(|h| h.empty.to_string())),
        "authoritative" => opt(h.map(|h| h.authoritative.to_owned())),
        "authenticode_sha256" => opt(a.and_then(|a| a.sha256.clone())),
        "authenticode_conformant" => opt(a.map(|a| a.conformant.to_string())),
        "is_pe" => pe.is_some().to_string(),
        "content_kind" => opt(id.kind.computed().map(|k| match &k.script_kind {
            Some(sc) => format!("script:{sc}"),
            None => k.content_kind.clone(),
        })),
        "mismatch_severity" => opt(id.kind.computed().map(|k| k.mismatch_severity.clone())),
        "pe_format" => opt(pe.map(|p| p.format.to_owned())),
        "is_dll" => opt(pe.map(|p| p.is_dll.to_string())),
        "is_kernel_driver" => opt(id.derived.is_kernel_driver.map(|b| b.to_string())),
        "is_dotnet" => opt(id.derived.is_dotnet.map(|b| b.to_string())),
        "requires_elevation" => opt(id.derived.requires_elevation.map(|b| b.to_string())),
        "original_file_name" => opt(v.and_then(|v| v.original_file_name.clone())),
        "file_version" => opt(v.and_then(|v| v.file_version_quad.clone())),
        "product_name" => opt(v.and_then(|v| v.product_name.clone())),
        "effective_file_name" => opt(id
            .derived
            .effective_file_name
            .as_ref()
            .map(|n| n.value.clone())),
        "effective_file_name_source" => opt(id
            .derived
            .effective_file_name
            .as_ref()
            .map(|n| n.source.to_owned())),
        "signing_state" => opt(s.map(|s| json_enum(&s.state))),
        "embedded" => opt(s.map(|s| json_enum(&s.embedded))),
        "catalog" => opt(s.map(|s| json_enum(&s.catalog))),
        "verification_error" => opt(s.map(|s| json_enum(&s.verification_error))),
        "signatures" => opt(id.signatures.computed().map(|v| v.len().to_string())),
        "signer_source" => opt(id.trusted_signer().map(|t| json_enum(&t.source))),
        "publisher" => opt(id.derived.publisher_name.clone()),
        "signer_leaf_sha1_thumbprint" => opt(id
            .trusted_signer()
            .and_then(|t| t.leaf.as_ref())
            .map(|c| c.sha1_thumbprint.clone())),
        "catalog_matches" => opt(id.catalog_matches.computed().map(|m| m.len().to_string())),
        "masquerade_score" => id.masquerade.score.to_string(),
        "masquerade_reasons" => {
            let mut k = reason_kinds(id);
            k.sort();
            k.join(",")
        }
        "recommended_level" => json_enum(&recommend(id).level),
        "embedded_invalid_reason" => opt(s.and_then(|s| s.embedded_invalid_reason.clone())),
        "msi_normalised_sha256" => opt(h.and_then(|h| h.msi_normalised_sha256.computed().cloned())),
        "script_normalised_sha256" => {
            opt(h.and_then(|h| h.script_normalised_sha256.computed().cloned()))
        }
        "script_signing_state" => opt(id.script.computed().map(|s| s.signing_state.to_owned())),
        "installer_kind" => opt(id.installer.computed().map(|i| i.kind.to_owned())),
        "product_code" => opt(id.installer.computed().and_then(|i| i.product_code.clone())),
        "package_pfn" => opt(id.package.computed().map(|p| p.pfn.clone())),
        "package_bundle" => opt(id.package.computed().map(|p| p.is_bundle.to_string())),
        "package_signature_issue" => opt(id
            .package
            .computed()
            .and_then(|p| p.signature_issue.clone())),
        "package_display_name" => opt(id
            .trusted_signer()
            .and_then(|t| t.package_display_name.clone())),
        "signature_kind" => opt(id
            .signatures
            .computed()
            .and_then(|v| v.first())
            .map(|s| s.kind.to_owned())),
        "fs_owner_trust_class" => opt(id.fs.owner.computed().map(|o| o.trust_class.clone())),
        "fs_path_user_writable" => opt(id
            .fs
            .user_writable
            .computed()
            .map(|w| w.path_user_writable.to_string())),
        "fs_location" => opt(id.fs.volume.computed().map(|v| v.location.clone())),
        "fs_file_system" => opt(id.fs.volume.computed().and_then(|v| v.fs_type.clone())),
        "fs_reparse" => opt(id
            .fs
            .reparse
            .computed()
            .map(|r| r.as_ref().map_or("none".to_owned(), |r| r.kind.clone()))),
        "fs_has_file_id" => opt(id
            .fs
            .file_id
            .computed()
            .map(|f| f.file_id.is_some().to_string())),
        k if k.starts_with("strength.") => opt(id
            .strengths
            .iter()
            .find(|s| Some(s.attribute) == k.strip_prefix("strength."))
            .map(|s| json_enum(&s.strength))),
        other => panic!("unknown expected key `{other}`"),
    }
}

#[test]
fn corpus_matches_the_manifest_and_covers_all_files() {
    let entries = manifest();
    let contexts = Contexts::new();
    let mut failures = Vec::new();
    let mut checked = 0;
    for e in &entries {
        let Some(id) = identify_entry(e, &contexts) else {
            continue;
        };
        checked += 1;
        assert_eq!(id.schema, "fileid.v1");
        for (key, want) in &e.expected {
            let want = match want {
                Yaml::Array(items) => {
                    let mut v: Vec<String> = items.iter().map(yaml_text).collect();
                    v.sort();
                    v.join(",")
                }
                other => yaml_text(other),
            };
            let got = actual(&id, key);
            if got != want {
                failures.push(format!("{}: {key}: expected {want}, got {got}", e.id));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(checked >= 20, "only {checked} entries ran");

    let used_syn: BTreeSet<&str> = entries
        .iter()
        .filter(|e| e.source == "synthetic")
        .map(|e| e.generator.as_str())
        .collect();
    for name in corpus_files().keys() {
        assert!(
            used_syn.contains(*name),
            "synthetic file {name} has no manifest entry"
        );
    }
    let listed_gen: BTreeSet<&str> = entries
        .iter()
        .filter(|e| e.source == "generated")
        .map(|e| e.file.as_str())
        .collect();
    let support = ["ca.der", "ca-2025-2027.crl", "corpus.cat", "expired.cat"];
    for name in generated_files().keys() {
        assert!(
            listed_gen.contains(*name) || support.contains(name),
            "{name} is generated but not in the manifest"
        );
    }
    assert!(!Path::new(&format!("{CORPUS}/files")).exists());
}

#[test]
fn protected_binaries_and_locations() {
    let contexts = Contexts::new();
    let mut anchors = TrustConfig::new();
    anchors.add_anchor("corpus-ca", &corpus_ca()).unwrap();
    let mut ctx = contexts.get("default");
    for trust in [&contexts.untrusted, &anchors] {
        ctx.code_trust = trust;
        let id = id_all(&signed_powershell(), "powershell.exe", &ctx);
        assert_eq!(id.masquerade.score, 0, "{:?}", id.masquerade);
        assert!(id.masquerade.unassessed.contains(&"known_binary_relocated"));
    }
    let mut ctx = contexts.get("trusted");
    ctx.code_trust = &contexts.untrusted;
    let id = id_all(&corpus_files()["powershell"], "powershell.exe", &ctx);
    assert!(
        id.masquerade
            .reasons
            .iter()
            .any(|r| matches!(r, MasqueradeReason::ProtectedNameClaimed { .. })),
        "{:?}",
        id.masquerade
    );

    // Location is unassessed when system32 uses an 8.3 short name or is unknown (#294).
    let mut short = folders();
    short.system32 = vec![normalize_win32(r"C:\WINDOW~1\System32").unwrap()];
    let mut unknown = folders();
    unknown.system32.clear();
    for (path, partial) in [
        (
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            &short,
        ),
        (r"C:\Users\alice\powershell.exe", &short),
        (r"C:\Users\alice\powershell.exe", &unknown),
    ] {
        let mut ctx = contexts.get("trusted");
        ctx.known_folders = Some(partial);
        let id = id_all(&signed_powershell(), path, &ctx);
        assert!(
            !id.masquerade.reasons.iter().any(|r| matches!(
                r,
                MasqueradeReason::KnownBinaryRelocated { moved: true, .. }
            )),
            "{path}: {:?}",
            id.masquerade
        );
        assert!(
            id.masquerade.unassessed.contains(&"known_binary_location"),
            "{path}: {:?}",
            id.masquerade
        );
    }
}

#[test]
fn catalog_revocation_clock_floor_and_expiry() {
    let contexts = Contexts::new();
    let plain = corpus_files()["plain"].clone();
    let baseline = id_all(&plain, "plain.exe", &contexts.get("trusted"));
    assert_eq!(
        baseline.signing_state.computed().unwrap().state,
        SigningStateKind::Trusted
    );

    // Revoked file hash beats catalog match (both PE and non-PE flat member).
    let sha = baseline.hashes.computed().unwrap().sha256.clone().unwrap();
    let mut rev = RevocationSet::new();
    rev.add_file_hash(Digest::parse(HashAlgorithm::Sha256, &sha).unwrap());
    let mut ctx = contexts.get("trusted");
    ctx.revocation = &rev;
    let id = id_all(&plain, "plain.exe", &ctx);
    let s = id.signing_state.computed().unwrap();
    assert_eq!(
        (s.state, s.verification_error.as_str()),
        (SigningStateKind::Invalid, "revoked_by_hash")
    );
    assert!(s.signer.is_none() && recommend(&id).level != RuleLevel::Publisher);

    let member = corpus_files()["flat-member"].clone();
    let mut rev = RevocationSet::new();
    rev.add_file_hash(
        hash_bytes(&member, AlgorithmSet::SHA256)
            .get(HashAlgorithm::Sha256)
            .unwrap()
            .clone(),
    );
    ctx.revocation = &rev;
    assert_eq!(
        id_all(&member, "member.txt", &ctx)
            .signing_state
            .computed()
            .unwrap()
            .state,
        SigningStateKind::Invalid
    );

    // Revoked catalog signer certificate vouches for nothing.
    let leaf = baseline.trusted_signer().unwrap().leaf.clone().unwrap();
    let mut rev = RevocationSet::new();
    rev.add_certificate(RevokedCertificate {
        cert: CertificateMatch::Sha256Thumbprint(leaf.sha256_thumbprint),
        revoked_at: None,
        reason: RevocationReason::Unspecified,
        source: RevocationSource::Policy,
    });
    ctx.revocation = &rev;
    let id = id_all(&plain, "plain.exe", &ctx);
    let s = id.signing_state.computed().unwrap();
    assert!(
        s.signer.is_none() && s.state != SigningStateKind::Trusted,
        "{s:?}"
    );
    assert!(
        id.catalog_matches
            .computed()
            .unwrap()
            .iter()
            .all(|m| m.signer_revoked)
    );

    // Clock floor applies to catalog files, and revocation is judged at the floor.
    let mut floor_ctx = contexts.get("trusted");
    floor_ctx.clock_floor = Some(NOW + 86_400);
    for (bytes, name) in [(&plain, "plain.exe"), (&member, "member.txt")] {
        assert!(
            id_all(bytes, name, &floor_ctx)
                .signing_state
                .computed()
                .unwrap()
                .clock_suspect,
            "{name}"
        );
    }
    assert!(!baseline.signing_state.computed().unwrap().clock_suspect);

    let mut crl_rev = RevocationSet::new();
    crl_rev
        .add_crl(Crl::from_der(&generated("ca-2025-2027.crl")).unwrap())
        .unwrap();
    crl_rev.mode = RevocationMode::OnlineRequired;
    crl_rev.failure = RevocationFailure::FailClosed;
    let state_at = |now: i64, floor: Option<i64>| {
        let mut c = contexts.get("trusted");
        c.revocation = &crl_rev;
        c.now = now;
        c.clock_floor = floor;
        id_all(&plain, "plain.exe", &c)
            .signing_state
            .computed()
            .unwrap()
            .state
    };
    let (in_2026, in_2028) = (1_767_225_600, 1_830_297_600);
    assert_eq!(state_at(in_2026, None), SigningStateKind::Trusted);
    assert_ne!(state_at(in_2026, Some(in_2028)), SigningStateKind::Trusted);

    // B1/B2 (#294): expired catalog, unjudged catalog, and SHA-1-only signature never vouch.
    let trusted = contexts.get("trusted");
    let driver = id_all(&corpus_files()["driver"], "palisade.sys", &trusted);
    let s = driver.signing_state.computed().unwrap();
    assert_eq!(
        (s.state, s.signer_issue),
        (SigningStateKind::Untrusted, Some(SignerIssue::ExpiredLeaf))
    );
    assert!(s.signer.is_none());
    let m = &driver.catalog_matches.computed().unwrap()[0];
    assert!(m.trusted && m.validity == Some(VerificationError::Expired));
    assert!(!is_publisher_level(recommend(&driver).level));

    let mut unjudged = CatalogStoreBuilder::new(StoreLimits::default())
        .trust(CatalogSource::System, contexts.trusted.clone());
    unjudged.add_bytes(CatalogSource::System, None, &generated("expired.cat"));
    let store = unjudged.build();
    let mut c2 = contexts.get("trusted");
    c2.catalogs = Some(&store);
    assert_ne!(
        id_all(&corpus_files()["driver"], "palisade.sys", &c2)
            .signing_state
            .computed()
            .unwrap()
            .state,
        SigningStateKind::Trusted
    );

    let sha1 = id_all(&generated("sha1-signed-tool.exe"), "extool.exe", &trusted);
    let s = sha1.signing_state.computed().unwrap();
    assert_eq!(
        (s.embedded, s.embedded_sha1_only, s.state),
        (EmbeddedState::Valid, true, SigningStateKind::Untrusted)
    );
    assert!(s.signer.is_none() && !is_publisher_level(recommend(&sha1).level));
}

#[test]
fn streams_invalid_and_recommendation_guards() {
    let contexts = Contexts::new();
    let default = contexts.get("default");
    let tool = corpus_files()["tool"].clone();

    // Named streams (ADS) and host extension checks.
    let k = reason_kinds(&id_all(&tool, r"C:\temp\a:invoice.pdf.exe", &default));
    assert!(
        k.contains(&"alternate_data_stream".to_owned())
            && k.contains(&"double_extension".to_owned()),
        "{k:?}"
    );
    let id = id_all(&tool, r"C:\temp\extool.pdf:ads:$DATA", &default);
    assert_eq!(
        (id.name.file_name.as_deref(), id.name.extension.as_deref()),
        (Some("extool.pdf"), Some("pdf"))
    );
    assert!(id.masquerade.score >= 50, "{:?}", id.masquerade);
    let id = id_all(&tool, r"C:\temp\a.txt:evil.exe", &default);
    for r in &id.masquerade.reasons {
        if let MasqueradeReason::ExtensionMismatch { extension, .. } = r {
            assert_eq!(extension, "txt");
        }
    }
    let k = reason_kinds(&id_all(
        &corpus_files()["python"],
        r"C:\temp\run.py:readme.txt",
        &default,
    ));
    assert!(k.contains(&"alternate_data_stream".to_owned()), "{k:?}");
    assert!(
        id_all(&tool, r"C:\temp\::$DATA", &default)
            .name
            .file_name
            .is_some()
    );

    // Tampered & revoked-signer files get no rule; unassessed/protected claims get no rule.
    for (bytes, name, ctx_name) in [
        (generated("tampered-tool.exe"), "x.exe", "trusted"),
        (
            generated("revoked-signed-tool.exe"),
            "extool.exe",
            "trusted_crl",
        ),
    ] {
        let id = id_all(&bytes, name, &contexts.get(ctx_name));
        assert_eq!(
            id.signing_state.computed().unwrap().state,
            SigningStateKind::Invalid
        );
        let rec = recommend(&id);
        assert_eq!(rec.level, RuleLevel::None, "{rec:?}");
        assert!(rec.values.is_empty());
    }

    let mut id = id_all(
        &signed_powershell(),
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        &default,
    );
    assert_eq!(id.masquerade.score, 0);
    assert!(
        id.masquerade.unassessed.contains(&"known_binary_relocated"),
        "{:?}",
        id.masquerade
    );
    assert_eq!(recommend(&id).level, RuleLevel::None);
    assert!(id.masquerade.claims_protected.is_some());
    id.masquerade.unassessed.clear();
    let rec = recommend(&id);
    assert_eq!(rec.level, RuleLevel::None, "{rec:?}");
    assert!(rec.values.is_empty());

    // Unverified refusal reasons explain missing catalogs vs unsupported file types.
    let plain_rec = recommend(&id_all(&corpus_files()["plain"], "plain.exe", &default));
    let why: Vec<&str> = plain_rec.refused.iter().map(|(_, w)| w.as_str()).collect();
    assert!(
        why.iter().any(|w| w.contains("no catalogs were given")),
        "{why:?}"
    );
    assert!(!why.iter().any(|w| w.contains("#52")), "{why:?}");
    let text_rec = recommend(&id_all(&corpus_files()["text"], "a.txt", &default));
    assert!(
        text_rec
            .refused
            .iter()
            .any(|(_, w)| w.contains("signatures are not read")),
        "{text_rec:?}"
    );
}

#[test]
fn non_pe_signatures_protected_impersonation_and_deep_tier() {
    let contexts = Contexts::new();
    let trusted = contexts.get("trusted");
    let fixture = contexts.get("fixture_roots");

    // Protected PE disguised with script/package/installer extension is still judged as PE.
    for name in [
        r"C:\Users\alice\AppData\Local\Temp\notepad.ps1",
        r"C:\Users\alice\AppData\Local\Temp\notepad.msix",
        r"C:\Users\alice\AppData\Local\Temp\notepad.msi",
    ] {
        let id = id_all(&signed_powershell(), name, &trusted);
        assert!(id.pe.is_computed(), "{name}");
        assert_eq!(
            (&id.script, &id.package, &id.installer),
            (
                &Field::NotApplicable,
                &Field::NotApplicable,
                &Field::NotApplicable
            )
        );
        assert!(
            id.masquerade
                .reasons
                .iter()
                .any(|r| matches!(r, MasqueradeReason::KnownBinaryRelocated { .. })),
            "{name}: {:?}",
            id.masquerade
        );
        assert_eq!(recommend(&id).level, RuleLevel::None, "{name}");
    }

    // Trusted script claiming protected OriginalFilename; trusted package claiming protected vendor.
    let reassess = |id: &mut FileIdentity| {
        id.masquerade = masquerade::assess(
            id,
            fixture.protected,
            fixture.code_trust,
            fixture.known_folders,
        );
    };
    let mut id = id_all(
        &fixture_set_file("script", "ps1-utf8bom-crlf.ps1"),
        "run.ps1",
        &fixture,
    );
    assert_eq!(recommend(&id).level, RuleLevel::Publisher);
    if let Field::Computed(s) = &mut id.script {
        s.signed_metadata
            .get_or_insert_with(Default::default)
            .original_filename = Some("PowerShell.EXE".to_owned());
    }
    reassess(&mut id);
    assert!(
        id.masquerade
            .reasons
            .iter()
            .any(|r| matches!(r, MasqueradeReason::ProtectedNameClaimed { .. })),
        "{:?}",
        id.masquerade
    );
    assert_eq!(recommend(&id).level, RuleLevel::None);

    let msix = fixture_set_file("package", "app-signed.msix");
    let mut id = id_all(&msix, "app.msix", &fixture);
    if let Field::Computed(p) = &mut id.package {
        p.display_name = Some("Palisade Test OS".to_owned());
    }
    reassess(&mut id);
    assert!(
        id.masquerade.unassessed.contains(&"signer_impersonation"),
        "{:?}",
        id.masquerade
    );
    assert_eq!(recommend(&id).level, RuleLevel::None);
    if let Field::Computed(p) = &mut id.package {
        p.display_name = Some("Example Org Tools".to_owned());
    }
    reassess(&mut id);
    assert!(
        id.masquerade
            .reasons
            .iter()
            .any(|r| matches!(r, MasqueradeReason::SignerImpersonation { .. })),
        "{:?}",
        id.masquerade
    );
    assert_eq!(recommend(&id).level, RuleLevel::None);

    // Non-PE signatures fold fail closed.
    let mut script = fixture_set_file("script", "ps1-utf8bom-crlf.ps1");
    let at = script.windows(5).position(|w| w == b"Write").unwrap();
    script[at] = b'w';
    let id = id_all(&script, "run.ps1", &fixture);
    let s = id.signing_state.computed().unwrap();
    assert_eq!(
        (s.state, s.embedded, recommend(&id).level),
        (
            SigningStateKind::Invalid,
            EmbeddedState::Invalid,
            RuleLevel::None
        )
    );

    let mut msi = fixture_set_file("installer", "product-sha256.msi");
    let at = msi
        .windows(21)
        .position(|w| w == b"Palisade Test Product")
        .unwrap();
    msi[at] ^= 0x20;
    let id = id_all(&msi, "product.msi", &fixture);
    assert_eq!(
        (
            id.signing_state.computed().unwrap().state,
            recommend(&id).level
        ),
        (SigningStateKind::Invalid, RuleLevel::None)
    );

    let cut = id_all(&msix[..msix.len() - 100], "app.msix", &fixture);
    assert_eq!(
        cut.signing_state.computed().unwrap().state,
        SigningStateKind::Unverified
    );
    assert!(!is_publisher_level(recommend(&cut).level));

    let mut doubled = msix.clone();
    let needle = b"AppxManifest.xml";
    let at = doubled
        .windows(needle.len())
        .rposition(|w| w == needle)
        .unwrap();
    doubled[at] = b'B';
    let id = id_all(&doubled, "app.msix", &fixture);
    let st = id.signing_state.computed().unwrap().state;
    assert!(
        !matches!(st, SigningStateKind::Trusted | SigningStateKind::Unsigned),
        "{st:?}"
    );
    assert!(!is_publisher_level(recommend(&id).level));

    let vbe = id_all(b"#@~^AAAAAA==^#~@", "run.vbe", &fixture);
    let s = vbe.signing_state.computed().unwrap();
    assert_eq!(
        (s.state, s.embedded),
        (SigningStateKind::Unverified, EmbeddedState::NotChecked)
    );

    // Deep tier merges like one pass; hash-only keeps normalised hashes unavailable for non-PE.
    let late_tiers: Tiers = [Tier::Context, Tier::Deep].into_iter().collect();
    for (set, file, name) in [
        ("script", "ps1-utf8bom-crlf.ps1", "run.ps1"),
        ("installer", "product-sha256.msi", "product.msi"),
        ("package", "app-signed.msix", "app.msix"),
    ] {
        let bytes = fixture_set_file(set, file);
        let mut early = identify_bytes(&bytes, Some(name), Tiers::EXECUTION, &fixture);
        if set == "script" {
            assert!(
                early
                    .masquerade
                    .unassessed
                    .contains(&"known_binary_relocated"),
                "{:?}",
                early.masquerade
            );
            assert_eq!(recommend(&early).level, RuleLevel::None);
        }
        assert!(
            early.merge(
                identify_bytes(&bytes, Some(name), late_tiers, &fixture),
                &fixture
            ),
            "{name}"
        );
        let all = id_all(&bytes, name, &fixture);
        assert_eq!(early, all, "{name}");
        assert!(all.computed_tiers.contains(Tier::Deep), "{name}");
    }

    let hash_only = Tiers::only(Tier::Hash);
    for (set, file, name) in [
        ("installer", "product-sha256.msi", "product.msi"),
        ("script", "ps1-utf8bom-crlf.ps1", "run.ps1"),
    ] {
        let h = identify_bytes(
            &fixture_set_file(set, file),
            Some(name),
            hash_only,
            &fixture,
        )
        .hashes
        .computed()
        .unwrap()
        .clone();
        assert!(
            matches!(h.msi_normalised_sha256, Field::Unavailable(_)),
            "{name}: {:?}",
            h.msi_normalised_sha256
        );
        assert!(
            matches!(h.script_normalised_sha256, Field::Unavailable(_)),
            "{name}: {:?}",
            h.script_normalised_sha256
        );
    }
    let pe_h = identify_bytes(&signed_powershell(), Some("a.exe"), hash_only, &fixture)
        .hashes
        .computed()
        .unwrap()
        .clone();
    assert_eq!(
        (pe_h.msi_normalised_sha256, pe_h.script_normalised_sha256),
        (Field::NotApplicable, Field::NotApplicable)
    );

    // Appended trailing data invalidates MSI and MSIX signatures (#343 B1).
    let signed_msi = fixture_set_file("installer", "product-sha256.msi");
    assert_eq!(
        id_all(&signed_msi, "product.msi", &fixture)
            .signing_state
            .computed()
            .unwrap()
            .state,
        SigningStateKind::Trusted
    );
    let mut app_msi = signed_msi;
    app_msi.extend_from_slice(&[0x41; 600]);
    for name in ["product.msi", "update.jar"] {
        let id = id_all(&app_msi, name, &fixture);
        let s = id.signing_state.computed().unwrap();
        assert_eq!(s.state, SigningStateKind::Invalid, "{name}: {s:?}");
        assert!(s.signer.is_none());
        assert!(
            s.embedded_invalid_reason
                .as_deref()
                .is_some_and(|r| r.starts_with("trailing data is not signed")),
            "{name}: {s:?}"
        );
        assert_eq!(recommend(&id).level, RuleLevel::None, "{name}");
        let i = id.installer.computed().unwrap();
        assert_eq!((i.trailing_bytes, i.signature_valid), (Some(600), false));
    }
    let mut unsigned_msi = fixture_set_file("installer", "product.msi");
    unsigned_msi.extend_from_slice(&[0x41; 600]);
    assert_ne!(
        id_all(&unsigned_msi, "product.msi", &fixture)
            .signing_state
            .computed()
            .unwrap()
            .state,
        SigningStateKind::Trusted
    );

    let mut app_msix = msix;
    app_msix.extend_from_slice(b"PK\x03\x04appended");
    for name in ["app.msix", "update.jar"] {
        let id = id_all(&app_msix, name, &fixture);
        let s = id.signing_state.computed().unwrap();
        assert!(
            !matches!(
                s.state,
                SigningStateKind::Trusted | SigningStateKind::Unsigned
            ),
            "{name}: {s:?}"
        );
        assert!(s.signer.is_none() && !is_publisher_level(recommend(&id).level));
    }
}

#[cfg(all(windows, feature = "os-trust"))]
#[test]
fn fs_context_and_stream_motw_on_windows() {
    use palisade_fileid::identity::IdentityStrength;
    let contexts = Contexts::new();
    let ctx = contexts.get("default");
    let id = identify(
        Path::new(r"C:\Windows\System32\notepad.exe"),
        Tiers::ALL,
        &ctx,
    )
    .unwrap();
    for (name, ok) in [
        ("file_id", id.fs.file_id.is_computed()),
        ("volume", id.fs.volume.is_computed()),
        ("owner", id.fs.owner.is_computed()),
        ("streams", id.fs.streams.is_computed()),
        ("reparse", id.fs.reparse.is_computed()),
    ] {
        assert!(ok, "{name}: {:?}", id.fs);
    }
    let path_str = |r: &FileIdentity| {
        r.strengths
            .iter()
            .find(|s| s.attribute == "path")
            .map(|s| s.strength)
    };
    let safe = id
        .fs
        .user_writable
        .computed()
        .is_some_and(|w| !w.path_user_writable && !w.change_perms_by_non_admin);
    assert_eq!(
        path_str(&id),
        Some(if safe {
            IdentityStrength::Medium
        } else {
            IdentityStrength::Weak
        }),
        "{:?}",
        id.fs.user_writable
    );
    assert_ne!(recommend(&id).level, RuleLevel::Path);

    let dir = common::ScratchDir::new("fsctx");
    let file = dir.0.join("extool.exe");
    std::fs::write(&file, b"MZ").unwrap();
    let id = identify(&file, Tiers::ALL, &ctx).unwrap();
    assert_eq!(
        path_str(&id),
        Some(IdentityStrength::Weak),
        "{:?}",
        id.fs.user_writable
    );

    // Named stream has no MOTW of its own (#344).
    let host = dir.0.join("host.txt");
    std::fs::write(&host, b"host").unwrap();
    let mut stream = host.as_os_str().to_owned();
    stream.push(":payload");
    std::fs::write(&stream, b"MZ payload").unwrap();
    let id = identify(Path::new(&stream), Tiers::ALL, &ctx).unwrap();
    assert_eq!(id.fs.motw, Field::NotApplicable);
    assert!(
        !id.errors.iter().any(|e| e.code == "motw_unreadable"),
        "{:?}",
        id.errors
    );
    assert_eq!(
        identify(&host, Tiers::ALL, &ctx).unwrap().fs.motw,
        Field::Computed(None)
    );
}

#[test]
fn rule_facts_for_the_policy_bridge() {
    let contexts = Contexts::new();
    let trusted = contexts.get("trusted");
    let id = id_all(&generated("signed-tool.exe"), "extool.exe", &trusted);
    let signer = id.trusted_signer().unwrap();
    let sig = &id.signatures.computed().unwrap()[0];
    let chain = sig.chain.as_ref().unwrap();
    assert!(chain.certs.len() == 2 && chain.complete);
    assert_eq!(
        (chain.certs.first(), chain.certs.last()),
        (signer.leaf.as_ref(), signer.root.as_ref())
    );
    let leaf = signer.leaf.as_ref().unwrap();
    let root = CertSummary::from_der(&corpus_ca()).unwrap();
    assert_eq!(signer.root.as_ref().unwrap().spki_sha256, root.spki_sha256);
    assert!(leaf.spki_sha256.len() == 64 && leaf.spki_sha256 != root.spki_sha256);
    assert_eq!(leaf.subject_cn.as_deref(), Some("Palisade Corpus Vendor"));
    assert_eq!(leaf.subject_o.as_deref(), Some("Palisade Tests"));
    assert_eq!(leaf.issuer_cn.as_deref(), Some("Palisade Corpus Root"));
    assert_eq!(
        leaf.subject_rfc4514.as_deref(),
        Some("CN=Palisade Corpus Vendor,O=Palisade Tests")
    );
    assert_eq!(
        leaf.extended_key_usage.as_deref(),
        Some(&["1.3.6.1.5.5.7.3.3".to_owned()][..])
    );
    assert_eq!(
        (&leaf.key_alg, leaf.signature_digest),
        (&KeyAlgorithm::Rsa, Some(DigestAlgorithm::Sha256))
    );
    assert!(leaf.key_bits.is_some_and(|b| b >= 2048));
    assert_eq!(
        (sig.rfc3161_timestamp, sig.expired_now),
        (Some(false), Some(false))
    );

    let mut late = contexts.get("trusted");
    late.now = leaf.not_after + 1;
    assert_eq!(
        id_all(&generated("signed-tool.exe"), "extool.exe", &late)
            .signatures
            .computed()
            .unwrap()[0]
            .expired_now,
        Some(true)
    );

    let cat = id_all(&corpus_files()["plain"], "plain.exe", &trusted);
    let cat_signer = cat.trusted_signer().unwrap();
    assert_eq!(cat_signer.source, TrustSource::Catalog);
    let m = &cat.catalog_matches.computed().unwrap()[0];
    assert!(m.signer_chain_complete);
    assert_eq!(
        (
            m.signer_chain.first(),
            m.signer_chain.last(),
            m.signer_chain.first()
        ),
        (
            cat_signer.leaf.as_ref(),
            cat_signer.root.as_ref(),
            m.signer.as_ref()
        )
    );

    let spec = common::VersionSpec {
        fixed: None,
        tables: vec![("040904B0", common::all_standard_strings())],
        translations: vec![(0x0409, 0x04b0)],
    };
    let with = id_all(
        &common::with_version(&spec).build(),
        "extool.exe",
        &contexts.get("default"),
    );
    assert_eq!(
        with.version().unwrap().legal_copyright.as_deref(),
        Some("(c) Example Org")
    );
    assert_eq!(
        id_all(
            &corpus_files()["tool"],
            "extool.exe",
            &contexts.get("default")
        )
        .version()
        .unwrap()
        .legal_copyright,
        None
    );
}
