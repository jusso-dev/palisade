//! Offline release MSI verification against the metadata produced by release.yml.
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use palisade_proto::secrets::sha256_hex;
use palisade_proto::update::PackageDigests;
use serde_json::{Value, json};

use crate::local_file::read_bounded;
use crate::output::{Format, render};
use crate::update;

const PROVENANCE: &str = "https://slsa.dev/provenance/v1";
const CYCLONEDX: &str = "https://cyclonedx.org/bom";
const REPO: &str = "jusso-dev/palisade";
// The release action's maximum SBOM size.
const MAX_SBOM: u64 = 16 * 1024 * 1024;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Palisade-<version>-<arch>.msi, beside its release update manifest and .cdx.json.
    artifact: PathBuf,
    /// Independently trusted update-signing public key (PEM or DER). Repeat for a threshold.
    #[arg(long = "key", required = true)]
    keys: Vec<PathBuf>,
    /// Number of trusted update keys required to sign.
    #[arg(long, default_value_t = 1)]
    threshold: u8,
    /// Local JSONL from gh attestation download for this MSI (both predicate types).
    #[arg(long)]
    bundle: PathBuf,
    /// Independently trusted local Sigstore roots from gh attestation trusted-root.
    #[arg(long)]
    trusted_root: PathBuf,
    /// Print the result as JSON, including verification failures.
    #[arg(long)]
    json: bool,
}

pub fn run(args: Args) -> ExitCode {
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

fn verify(args: &Args) -> Result<Value, String> {
    let package = args
        .artifact
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let suffix = package
        .strip_prefix("Palisade-")
        .and_then(|s| s.strip_suffix(".msi"))
        .ok_or("expected the release filename Palisade-<version>-<arch>.msi")?;
    let sidecar = |ext| {
        args.artifact
            .with_file_name(format!("palisade-{suffix}{ext}"))
    };
    let root = update::trusted_root(&args.keys, args.threshold)?;
    let manifest_path = sidecar("-update.json");
    let manifest = update::verified_manifest(&manifest_path, &root, update::now()?)
        .map_err(|error| format!("{}: {error}", manifest_path.display()))?;
    if package != update::package_name(manifest.version, manifest.arch) {
        return Err("MSI filename does not match the signed version and architecture".into());
    }
    let bytes = read_bounded(&args.artifact, manifest.size)
        .map_err(|e| format!("{}: {e}", args.artifact.display()))?;
    manifest
        .check_package(&PackageDigests::of(&bytes))
        .map_err(|e| e.to_string())?;
    drop(bytes);

    let sbom_name = format!("palisade-{suffix}.cdx.json");
    let sbom_bytes =
        read_bounded(&sidecar(".cdx.json"), MAX_SBOM).map_err(|e| format!("{sbom_name}: {e}"))?;
    let sbom: Value =
        serde_json::from_slice(&sbom_bytes).map_err(|e| format!("{sbom_name}: {e}"))?;
    if sbom["bomFormat"] != "CycloneDX" {
        return Err(format!("{sbom_name}: expected CycloneDX"));
    }
    let sha256 = manifest.sha256.to_string();
    let sbom_sha256 = sha256_hex(&sbom_bytes).to_string();
    let tag = format!("refs/tags/v{}", manifest.version);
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
    Ok(json!({
        "verified": true,
        "package": package,
        "sha256": sha256,
        "signed_manifest_version": manifest.manifest_version,
        "expires_at": manifest.expires_at,
        "provenance_ref": tag,
        "sbom": sbom_name,
        "sbom_sha256": sbom_sha256,
        "authenticode": "unchecked",
        "checksum_signature": "unchecked"
    }))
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
    let artifact = local(&args.artifact)?;
    let bundle = local(&args.bundle)?;
    let trusted_root = local(&args.trusted_root)?;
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
