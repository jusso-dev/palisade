//! Offline release MSI verification against signed update metadata (legacy
//! release manifest or 4-role TUF chain), Authenticode publisher SPKI pins,
//! SLSA build provenance, and CycloneDX SBOM attestations (#226).

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use palisade_proto::events::{Sha256Hex, Timestamp};
use palisade_proto::secrets::sha256_hex;
use palisade_proto::update::publisher::verify_authenticode_publisher_pins;
use palisade_proto::update::{AgentVersion, PackageDigests};
use serde_json::{Value, json};

use crate::local_file::read_bounded;
use crate::output::{Format, render};
use crate::update;

const PROVENANCE: &str = "https://slsa.dev/provenance/v1";
const CYCLONEDX: &str = "https://cyclonedx.org/bom";
const REPO: &str = "jusso-dev/palisade";
// The release action's maximum SBOM size.
const MAX_SBOM: u64 = 16 * 1024 * 1024;

#[derive(Debug, clap::Subcommand)]
pub enum VerifySubcommand {
    /// Verify a script's embedded signature, JAR signature, or Python launcher stub offline (#95).
    Script(crate::scripts::VerifyScriptArgs),
}

#[derive(Debug, clap::Args)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub struct Args {
    #[command(subcommand)]
    subcommand: Option<VerifySubcommand>,
    /// `Palisade-<version>-<arch>.msi`, beside its release update manifest and .cdx.json.
    #[arg(required = true)]
    artifact: Option<PathBuf>,
    /// Independently trusted update-signing public key (PEM or DER). Repeat for a threshold.
    #[arg(long = "key", required_unless_present = "tuf_repo")]
    keys: Vec<PathBuf>,
    /// Number of trusted update keys required to sign (legacy manifest mode).
    #[arg(long, default_value_t = 1)]
    threshold: u8,
    /// Local TUF repository or exported bundle directory (`metadata/` + `targets/`).
    #[arg(long, requires = "tuf_root")]
    tuf_repo: Option<PathBuf>,
    /// Independently trusted pinned TUF `root.json` (used with `--tuf-repo`).
    #[arg(long, requires = "tuf_repo")]
    tuf_root: Option<PathBuf>,
    /// Pinned Authenticode publisher SPKI SHA-256 (leaf or intermediate cert). Repeat for multiple pins.
    #[arg(long = "publisher-spki")]
    publisher_spki: Vec<String>,
    /// Local JSONL from gh attestation download for this MSI (both predicate types).
    #[arg(long, required = true)]
    bundle: Option<PathBuf>,
    /// Independently trusted local Sigstore roots from gh attestation trusted-root.
    #[arg(long, required = true)]
    trusted_root: Option<PathBuf>,
    /// Print the result as JSON, including verification failures.
    #[arg(long)]
    json: bool,
}

pub fn run(args: Args) -> ExitCode {
    if let Some(VerifySubcommand::Script(script_args)) = args.subcommand {
        return crate::scripts::run_verify_script(script_args);
    }
    let (code, report) = match verify(&args) {
        Ok(report) => (ExitCode::SUCCESS, report),
        Err(error) => (
            ExitCode::FAILURE,
            json!({"verified": false, "error": error}),
        ),
    };
    let format = if args.json {
        Format::Json
    } else {
        Format::Table
    };
    print!("{}", render(&report, format, false));
    code
}

struct VerifiedMetadata {
    version: AgentVersion,
    sha256: String,
    signed_manifest_version: u64,
    expires_at: Timestamp,
    tuf_root_version: Option<u64>,
    tuf_snapshot_version: Option<u64>,
    tuf_timestamp_version: Option<u64>,
    publisher_pins: Vec<Sha256Hex>,
}

fn verify(args: &Args) -> Result<Value, String> {
    let artifact = args
        .artifact
        .as_deref()
        .ok_or("missing required release MSI artifact path")?;
    let package = artifact
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let suffix = package
        .strip_prefix("Palisade-")
        .and_then(|s| s.strip_suffix(".msi"))
        .ok_or("expected the release filename Palisade-<version>-<arch>.msi")?;
    let sidecar = |ext| artifact.with_file_name(format!("palisade-{suffix}{ext}"));

    let cli_pins = update::tuf::parse_spki_pins(&args.publisher_spki)?;
    let at = update::now()?;

    let (meta, bytes) = match (&args.tuf_repo, &args.tuf_root) {
        (Some(repo), Some(tuf_root)) => {
            let loaded = update::tuf::load_and_verify_repo(repo, tuf_root, at)?;
            let verified = &loaded.verified;
            let target = verified
                .targets
                .find_by_name(package)
                .ok_or_else(|| format!("TUF targets metadata does not list {package}"))?;
            if package != update::package_name(target.version, target.platform.to_arch()) {
                return Err("MSI filename does not match TUF target version and platform".into());
            }
            let bytes = read_bounded(artifact, target.length)
                .map_err(|e| format!("{}: {e}", artifact.display()))?;
            target
                .check_package(&PackageDigests::of(&bytes))
                .map_err(|e| e.to_string())?;

            let mut publisher_pins = Vec::new();
            for &p in verified.root.publisher_spki_pins.iter() {
                if !publisher_pins.contains(&p) {
                    publisher_pins.push(p);
                }
            }
            for &p in target.publisher_spki_pins.iter() {
                if !publisher_pins.contains(&p) {
                    publisher_pins.push(p);
                }
            }
            for &p in &cli_pins {
                if !publisher_pins.contains(&p) {
                    publisher_pins.push(p);
                }
            }

            (
                VerifiedMetadata {
                    version: target.version,
                    sha256: target.sha256.to_string(),
                    signed_manifest_version: verified.targets.version,
                    expires_at: verified.timestamp.expires_at,
                    tuf_root_version: Some(verified.root.version),
                    tuf_snapshot_version: Some(verified.snapshot.version),
                    tuf_timestamp_version: Some(verified.timestamp.version),
                    publisher_pins,
                },
                bytes,
            )
        }
        _ => {
            let root = update::trusted_root(&args.keys, args.threshold)?;
            let manifest_path = sidecar("-update.json");
            let manifest = update::verified_manifest(&manifest_path, &root, at)
                .map_err(|error| format!("{}: {error}", manifest_path.display()))?;
            if package != update::package_name(manifest.version, manifest.arch) {
                return Err(
                    "MSI filename does not match the signed version and architecture".into(),
                );
            }
            let bytes = read_bounded(artifact, manifest.size)
                .map_err(|e| format!("{}: {e}", artifact.display()))?;
            manifest
                .check_package(&PackageDigests::of(&bytes))
                .map_err(|e| e.to_string())?;
            (
                VerifiedMetadata {
                    version: manifest.version,
                    sha256: manifest.sha256.to_string(),
                    signed_manifest_version: manifest.manifest_version,
                    expires_at: manifest.expires_at,
                    tuf_root_version: None,
                    tuf_snapshot_version: None,
                    tuf_timestamp_version: None,
                    publisher_pins: cli_pins,
                },
                bytes,
            )
        }
    };

    // Authenticode publisher SPKI pin check (leaf or intermediate) when pins are supplied.
    let (authenticode_status, matched_spki, pin_match_kind) = if meta.publisher_pins.is_empty() {
        ("unchecked", None, None)
    } else {
        let verified_pub = verify_authenticode_publisher_pins(&bytes, &meta.publisher_pins)
            .map_err(|e| format!("Authenticode publisher pin check failed: {e}"))?;
        (
            "verified",
            Some(verified_pub.matched_pin.to_string()),
            Some(verified_pub.match_kind.as_str()),
        )
    };
    drop(bytes);

    let sbom_name = format!("palisade-{suffix}.cdx.json");
    let sbom_bytes =
        read_bounded(&sidecar(".cdx.json"), MAX_SBOM).map_err(|e| format!("{sbom_name}: {e}"))?;
    let sbom: Value =
        serde_json::from_slice(&sbom_bytes).map_err(|e| format!("{sbom_name}: {e}"))?;
    if sbom["bomFormat"] != "CycloneDX" {
        return Err(format!("{sbom_name}: expected CycloneDX"));
    }
    let sha256 = meta.sha256;
    let sbom_sha256 = sha256_hex(&sbom_bytes).to_string();
    let tag = format!("refs/tags/v{}", meta.version);
    // release.yml attests one SHA256SUMS subject list, then attests the
    // CycloneDX document as a predicate specifically about this package.
    let provenance = verified_statements(args, &tag, PROVENANCE)?;
    if !provenance
        .iter()
        .any(|s| has_subject(s, package, &sha256) && has_subject(s, &sbom_name, &sbom_sha256))
    {
        return Err("signed provenance does not cover these MSI and SBOM bytes".into());
    }
    let statements = verified_statements(args, &tag, CYCLONEDX)?;
    if !statements
        .iter()
        .any(|s| has_subject(s, package, &sha256) && s["predicate"] == sbom)
    {
        return Err("signed CycloneDX predicate does not bind this SBOM to this MSI".into());
    }

    let mut report = json!({
        "verified": true,
        "package": package,
        "sha256": sha256,
        "signed_manifest_version": meta.signed_manifest_version,
        "expires_at": meta.expires_at,
        "provenance_ref": tag,
        "sbom": sbom_name,
        "sbom_sha256": sbom_sha256,
        "authenticode": authenticode_status,
        "checksum_signature": "unchecked"
    });
    if let Some(obj) = report.as_object_mut() {
        if let Some(spki) = matched_spki {
            obj.insert("publisher_spki_sha256".to_owned(), Value::String(spki));
        }
        if let Some(kind) = pin_match_kind {
            obj.insert(
                "publisher_pin_match".to_owned(),
                Value::String(kind.to_owned()),
            );
        }
        if let Some(v) = meta.tuf_root_version {
            obj.insert("tuf_root_version".to_owned(), Value::from(v));
        }
        if let Some(v) = meta.tuf_snapshot_version {
            obj.insert("tuf_snapshot_version".to_owned(), Value::from(v));
        }
        if let Some(v) = meta.tuf_timestamp_version {
            obj.insert("tuf_timestamp_version".to_owned(), Value::from(v));
        }
    }
    Ok(report)
}

fn has_subject(statement: &Value, name: &str, sha256: &str) -> bool {
    statement["subject"].as_array().is_some_and(|subjects| {
        subjects
            .iter()
            .any(|subject| subject["name"] == name && subject["digest"]["sha256"] == sha256)
    })
}

fn verified_statements(args: &Args, tag: &str, predicate: &str) -> Result<Vec<Value>, String> {
    // Absolute file paths also keep gh from interpreting a local name as an
    // OCI reference. Empty bundle/root flags would re-enable network lookup.
    let local = |path: &Path| {
        let metadata = path
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if !metadata.is_file() {
            return Err(format!("{}: expected a regular file", path.display()));
        }
        std::path::absolute(path).map_err(|e| format!("{}: {e}", path.display()))
    };
    let artifact = local(
        args.artifact
            .as_deref()
            .ok_or("missing required release MSI artifact path")?,
    )?;
    let bundle = local(
        args.bundle
            .as_deref()
            .ok_or("missing required `--bundle` path")?,
    )?;
    let trusted_root = local(
        args.trusted_root
            .as_deref()
            .ok_or("missing required `--trusted-root` path")?,
    )?;
    let output = Command::new("gh")
        .args([
            "attestation",
            "verify",
            "--hostname",
            "github.com",
            "--repo",
            REPO,
            "--cert-identity",
            &format!("https://github.com/{REPO}/.github/workflows/release.yml@{tag}"),
            "--source-ref",
            tag,
            "--deny-self-hosted-runners",
            "--predicate-type",
            predicate,
            "--format",
            "json",
            "--jq",
            "[.[].verificationResult.statement]",
            "--bundle",
        ])
        .arg(bundle)
        .arg("--custom-trusted-root")
        .arg(trusted_root)
        .arg("--")
        .arg(artifact)
        .env("GH_NO_UPDATE_NOTIFIER", "1")
        .env("GH_PROMPT_DISABLED", "1")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run gh attestation verify: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "{predicate} attestation: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("invalid gh verification result: {e}"))
}
