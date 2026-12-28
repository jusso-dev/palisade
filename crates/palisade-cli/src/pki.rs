//! `pal pki`: offline PKI ceremony and emergency rotation commands (#224).
//!
//! All private keys written to disk are sealed with `FileSigner` (`PLSK` v1:
//! PBKDF2-HMAC-SHA256 with 600,000 iterations + AES-256-GCM) and written with
//! owner-only permissions (`0600` on Unix). Passphrases are read only from a
//! file (`--passphrase-file <PATH>`) or standard input (`-`), never from
//! command-line flags or environment variables (#227), and no private key
//! material or passphrase is ever printed.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;

use base64::Engine as _;
use clap::{Args, Subcommand, ValueEnum};
use palisade_proto::events::{Sha256Hex, Timestamp};
use palisade_proto::pki::issue::{CaCertificate, RevocationReason, Revoked, revocation_list};
use palisade_proto::pki::sealed_key::decode_header;
use palisade_proto::pki::trust_set::MAX_ENVELOPE_LEN;
use palisade_proto::pki::{
    Clock as _, Domain, FileSigner, KeyPurpose, KeyStatus, KeyType, Kid, PublicKey,
    SignatureAlgorithm, SignedTrustSet, Signer, SystemClock, TrustSet, TrustedKey,
    UpdateRootPointer, Validity,
};
use serde_json::json;
use zeroize::Zeroizing;

/// Microseconds per day.
const MICROS_PER_DAY: i64 = 86_400 * 1_000_000;
/// Maximum passphrase input read from a file or stdin (4 KiB).
const MAX_PASSPHRASE_BYTES: usize = 4096;
/// Maximum certificate or public key file size read from disk (256 KiB).
const MAX_CERT_FILE_BYTES: usize = 256 * 1024;
/// Default root CA validity in days (10 years).
const DEFAULT_ROOT_VALID_DAYS: u32 = 3650;
/// Default issuing CA validity in days (5 years).
const DEFAULT_ISSUING_VALID_DAYS: u32 = 1825;
/// Default signing-key trust-set validity in days (1 year).
const DEFAULT_KEY_VALID_DAYS: u32 = 365;
/// Default emergency CRL validity in days (7 days).
const DEFAULT_CRL_VALID_DAYS: u32 = 7;

/// Top-level `pal pki` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Offline root CA ceremony commands (run on an air-gapped machine).
    Root {
        #[command(subcommand)]
        command: RootCommand,
    },
    /// Generate a sealed signing key pair for policy, unlock, trust-set or
    /// issuing-CA use.
    Keygen(KeygenArgs),
    /// Execute an emergency key rotation (`--scope issuing,policy,unlock`):
    /// revokes the compromised issuing CA, generates replacement keys, and
    /// publishes a root-signed trust set excluding compromised keys.
    EmergencyRotate(EmergencyRotateArgs),
}

/// Offline root CA ceremony subcommands.
#[derive(Debug, Subcommand)]
pub enum RootCommand {
    /// Generate an offline root CA key (sealed with PBKDF2 + AES-256-GCM) and
    /// self-signed root certificate.
    Init(RootInitArgs),
    /// Sign an issuing CA (intermediate) certificate from the offline root CA.
    SignIntermediate(SignIntermediateArgs),
    /// Build and sign a canonical SignedTrustSet manifest with chained
    /// endorsement.
    SignTrustset(SignTrustsetArgs),
}

/// Arguments for `pal pki root init`.
#[derive(Debug, Args)]
pub struct RootInitArgs {
    /// Output directory for `root-ca.key.plsk`, `root-ca.crt.der`,
    /// `root-ca.crt.pem` and `root-ca.pub.pem`.
    #[arg(long)]
    pub out_dir: PathBuf,
    /// Common name written into the root CA certificate.
    #[arg(long, default_value = "Palisade Root CA")]
    pub name: String,
    /// Root certificate validity lifetime in days.
    #[arg(long, default_value_t = DEFAULT_ROOT_VALID_DAYS)]
    pub valid_days: u32,
    /// File holding the sealing passphrase, or `-` to read from stdin.
    #[arg(long)]
    pub passphrase_file: PathBuf,
    /// Optional RFC 3339 UTC timestamp override (defaults to system clock).
    #[arg(long)]
    pub now: Option<String>,
}

/// Arguments for `pal pki root sign-intermediate`.
#[derive(Debug, Args)]
pub struct SignIntermediateArgs {
    /// Sealed offline root CA private key (`root-ca.key.plsk`).
    #[cfg_attr(
        feature = "pkcs11",
        arg(
            required_unless_present = "pkcs11_module",
            conflicts_with = "pkcs11_module"
        )
    )]
    #[cfg_attr(not(feature = "pkcs11"), arg(required = true))]
    #[arg(long)]
    pub root_key: Option<PathBuf>,
    /// Trusted PKCS#11 module (absolute path) holding the offline root key.
    #[cfg(feature = "pkcs11")]
    #[arg(long, requires_all = ["pkcs11_slot", "pkcs11_device_label", "pkcs11_label"])]
    pub pkcs11_module: Option<PathBuf>,
    /// PKCS#11 slot ID in decimal.
    #[cfg(feature = "pkcs11")]
    #[arg(long, requires = "pkcs11_module")]
    pub pkcs11_slot: Option<u64>,
    /// Public label of the PKCS#11 token in the selected slot.
    #[cfg(feature = "pkcs11")]
    #[arg(long, requires = "pkcs11_module")]
    pub pkcs11_device_label: Option<String>,
    /// Label shared by the root public and private token objects.
    #[cfg(feature = "pkcs11")]
    #[arg(long, requires = "pkcs11_module")]
    pub pkcs11_label: Option<String>,
    /// Optional object ID as hexadecimal byte pairs.
    #[cfg(feature = "pkcs11")]
    #[arg(long, requires = "pkcs11_module")]
    pub pkcs11_id: Option<String>,
    /// Offline root CA certificate (DER or PEM).
    #[arg(long)]
    pub root_cert: PathBuf,
    /// File holding the root key passphrase or token PIN, or `-` to read from stdin.
    #[arg(long)]
    pub root_passphrase_file: PathBuf,
    /// Output directory for the signed issuing CA artefacts.
    #[arg(long)]
    pub out_dir: PathBuf,
    /// Common name written into the issuing CA certificate.
    #[arg(long, default_value = "Palisade Issuing CA")]
    pub name: String,
    /// Issuing CA certificate validity lifetime in days.
    #[arg(long, default_value_t = DEFAULT_ISSUING_VALID_DAYS)]
    pub valid_days: u32,
    /// Existing issuing CA public key (DER or PEM SubjectPublicKeyInfo), for
    /// example exported from an HSM or cloud KMS. Mutually exclusive with
    /// `--issuing-passphrase-file`.
    #[arg(long, conflicts_with = "issuing_passphrase_file")]
    pub subject_public_key: Option<PathBuf>,
    /// Generate a fresh issuing CA key and seal it to `issuing-ca.key.plsk`
    /// using the passphrase in this file (or `-` if `--root-passphrase-file`
    /// is not `-`). Mutually exclusive with `--subject-public-key`.
    #[arg(long, conflicts_with = "subject_public_key")]
    pub issuing_passphrase_file: Option<PathBuf>,
    /// Optional RFC 3339 UTC timestamp override (defaults to system clock).
    #[arg(long)]
    pub now: Option<String>,
}

/// Arguments for `pal pki root sign-trustset`.
#[derive(Debug, Args)]
pub struct SignTrustsetArgs {
    /// Sealed `root-ca` or `trust-set` signing key (`.plsk`). Repeat to
    /// dual-sign during a trust-key rotation.
    #[arg(long = "signer-key", required = true)]
    pub signer_keys: Vec<PathBuf>,
    /// Passphrase file (or `-` for stdin) for `--signer-key`. Supply once to
    /// reuse across all signer keys, or once per `--signer-key`.
    #[arg(long = "passphrase-file", required = true)]
    pub passphrase_files: Vec<PathBuf>,
    /// Monotonic trust set version (>= 1).
    #[arg(long)]
    pub trust_version: u64,
    /// Additional `root-ca` public key or certificate (DER/PEM) to list as a
    /// trusted trust-set verifier.
    #[arg(long = "root-key-pub")]
    pub root_keys: Vec<PathBuf>,
    /// Additional `trust-set` public key (DER/PEM SPKI) to endorse in the set.
    #[arg(long = "trust-set-key")]
    pub trust_set_keys: Vec<PathBuf>,
    /// Server CA SPKI SHA-256 pin (64 lowercase hex digits) or path to a
    /// DER/PEM CA certificate or SPKI file. Repeatable.
    #[arg(long = "server-pin")]
    pub server_pins: Vec<String>,
    /// Active `policy-signing` public key (DER/PEM SPKI). Repeatable.
    #[arg(long = "policy-key")]
    pub policy_keys: Vec<PathBuf>,
    /// Retiring `policy-signing` public key (DER/PEM SPKI) kept during
    /// dual-signed rotation overlap. Repeatable.
    #[arg(long = "retiring-policy-key")]
    pub retiring_policy_keys: Vec<PathBuf>,
    /// Active `unlock-token` public key (DER/PEM SPKI). Repeatable.
    #[arg(long = "unlock-key")]
    pub unlock_keys: Vec<PathBuf>,
    /// Retiring `unlock-token` public key (DER/PEM SPKI) kept during overlap.
    #[arg(long = "retiring-unlock-key")]
    pub retiring_unlock_keys: Vec<PathBuf>,
    /// Optional update-signing root metadata version (#226).
    #[arg(long, requires = "update_root_sha256")]
    pub update_root_version: Option<u64>,
    /// Optional update-signing root metadata SHA-256 (64 lowercase hex digits).
    #[arg(long, requires = "update_root_version")]
    pub update_root_sha256: Option<String>,
    /// Validity lifetime in days assigned to listed keys.
    #[arg(long, default_value_t = DEFAULT_KEY_VALID_DAYS)]
    pub key_valid_days: u32,
    /// Output path for the canonical signed trust-set envelope.
    #[arg(long)]
    pub out: PathBuf,
    /// Optional RFC 3339 UTC timestamp override (defaults to system clock).
    #[arg(long)]
    pub now: Option<String>,
}

/// Purpose choices for `pal pki keygen`.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum KeygenPurpose {
    /// Online issuing CA key (P-384 only).
    IssuingCa,
    /// Online trust-set signing key (P-384 only).
    TrustSet,
    /// Policy bundle signing key (P-384 or Ed25519).
    PolicySigning,
    /// Break-glass unlock token signing key (P-384 or Ed25519).
    UnlockToken,
}

impl From<KeygenPurpose> for KeyPurpose {
    fn from(value: KeygenPurpose) -> Self {
        match value {
            KeygenPurpose::IssuingCa => Self::IssuingCa,
            KeygenPurpose::TrustSet => Self::TrustSet,
            KeygenPurpose::PolicySigning => Self::PolicySigning,
            KeygenPurpose::UnlockToken => Self::UnlockToken,
        }
    }
}

/// Algorithm choices for `pal pki keygen`.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum AlgorithmArg {
    /// ECDSA over P-384 with SHA-384 (default).
    EcdsaP384Sha384,
    /// Pure Ed25519 (allowed for `policy-signing` and `unlock-token` only).
    Ed25519,
}

impl From<AlgorithmArg> for SignatureAlgorithm {
    fn from(value: AlgorithmArg) -> Self {
        match value {
            AlgorithmArg::EcdsaP384Sha384 => Self::EcdsaP384Sha384,
            AlgorithmArg::Ed25519 => Self::Ed25519,
        }
    }
}

/// Arguments for `pal pki keygen`.
#[derive(Debug, Args)]
pub struct KeygenArgs {
    /// Signing purpose bound into the sealed key header.
    #[arg(long, value_enum)]
    pub purpose: KeygenPurpose,
    /// Signature algorithm.
    #[arg(long, value_enum, default_value_t = AlgorithmArg::EcdsaP384Sha384)]
    pub algorithm: AlgorithmArg,
    /// File holding the sealing passphrase, or `-` to read from stdin.
    #[arg(long)]
    pub passphrase_file: PathBuf,
    /// Output path for the sealed private key file (`.plsk`); refuses to
    /// overwrite an existing file.
    #[arg(long)]
    pub out_key: PathBuf,
    /// Output path for the PEM public key; refuses to overwrite an existing
    /// file.
    #[arg(long)]
    pub out_public: PathBuf,
}

/// Arguments for `pal pki emergency-rotate`.
#[derive(Debug, Args)]
pub struct EmergencyRotateArgs {
    /// Comma-separated scopes to rotate: any non-empty subset of
    /// `issuing,policy,unlock`.
    #[arg(long, value_delimiter = ',', required = true)]
    pub scope: Vec<String>,
    /// Sealed offline root CA private key (`root-ca.key.plsk`).
    #[arg(long)]
    pub root_key: PathBuf,
    /// Offline root CA certificate (DER or PEM).
    #[arg(long)]
    pub root_cert: PathBuf,
    /// File holding the root key passphrase, or `-` to read from stdin.
    #[arg(long)]
    pub root_passphrase_file: PathBuf,
    /// File holding the passphrase used to seal newly generated replacement
    /// keys. Defaults to `--root-passphrase-file` when it is not `-`.
    #[arg(long)]
    pub new_passphrase_file: Option<PathBuf>,
    /// Previous canonical `SignedTrustSet` envelope. Unaffected keys, server
    /// pins and the update-root pointer are carried forward, and
    /// `trust_version` defaults to `previous + 1`.
    #[arg(long)]
    pub previous_trust_set: Option<PathBuf>,
    /// Offline-trusted `trust-set` or `root-ca` public key or certificate
    /// (DER or PEM) used to verify `--previous-trust-set` when it was signed
    /// by an online trust-set key rather than the offline root CA key.
    /// Repeatable.
    #[arg(long = "previous-trust-key", requires = "previous_trust_set")]
    pub previous_trust_keys: Vec<PathBuf>,
    /// Explicit monotonic `trust_version` for the replacement trust set.
    #[arg(long)]
    pub trust_version: Option<u64>,
    /// Compromised issuing CA certificate (DER or PEM) to revoke in a fresh
    /// root-signed CRL with reason `CaCompromise`.
    #[arg(long)]
    pub compromised_issuing_cert: Option<PathBuf>,
    /// Monotonic CRL number written into `revocation-list.crl.der`.
    #[arg(long, default_value_t = 1)]
    pub crl_number: u64,
    /// CRL validity window in days.
    #[arg(long, default_value_t = DEFAULT_CRL_VALID_DAYS)]
    pub crl_valid_days: u32,
    /// Common name for the replacement issuing CA certificate.
    #[arg(long, default_value = "Palisade Issuing CA (Emergency Rotated)")]
    pub issuing_name: String,
    /// Replacement issuing CA validity in days.
    #[arg(long, default_value_t = DEFAULT_ISSUING_VALID_DAYS)]
    pub issuing_valid_days: u32,
    /// Validity in days for newly generated signing keys in the trust set.
    #[arg(long, default_value_t = DEFAULT_KEY_VALID_DAYS)]
    pub key_valid_days: u32,
    /// Output directory for replacement keys, certificates, CRL, trust set and
    /// JSON rotation report.
    #[arg(long)]
    pub out_dir: PathBuf,
    /// Optional RFC 3339 UTC timestamp override (defaults to system clock).
    #[arg(long)]
    pub now: Option<String>,
}

/// Parsed emergency rotation scope flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RotateScope {
    issuing: bool,
    policy: bool,
    unlock: bool,
}

impl RotateScope {
    fn parse(raw: &[String]) -> Result<Self, String> {
        let mut scope = Self::default();
        for item in raw {
            let trimmed = item.trim();
            match trimmed {
                "issuing" => scope.issuing = true,
                "policy" => scope.policy = true,
                "unlock" => scope.unlock = true,
                other => {
                    return Err(format!(
                        "unknown --scope value {other:?}; expected comma-separated subset of issuing,policy,unlock"
                    ));
                }
            }
        }
        if !scope.issuing && !scope.policy && !scope.unlock {
            return Err("--scope must select at least one of issuing, policy, unlock".to_owned());
        }
        Ok(scope)
    }

    fn labels(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.issuing {
            out.push("issuing");
        }
        if self.policy {
            out.push("policy");
        }
        if self.unlock {
            out.push("unlock");
        }
        out
    }
}

/// Entry point for `pal pki`.
pub fn run(command: Command) -> ExitCode {
    let result = match command {
        Command::Root { command } => match command {
            RootCommand::Init(args) => root_init(&args),
            RootCommand::SignIntermediate(args) => root_sign_intermediate(&args),
            RootCommand::SignTrustset(args) => root_sign_trustset(&args),
        },
        Command::Keygen(args) => keygen(&args),
        Command::EmergencyRotate(args) => emergency_rotate(&args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("pal pki: {error}");
            ExitCode::FAILURE
        }
    }
}

fn root_init(args: &RootInitArgs) -> Result<(), String> {
    if args.valid_days == 0 {
        return Err("--valid-days must be at least 1".to_owned());
    }
    let now = resolve_now(args.now.as_deref())?;
    let validity = validity_from_days(now, args.valid_days)?;
    let passphrase = read_passphrase(&args.passphrase_file)?;

    let mut signer = FileSigner::new();
    let (kid, sealed) = signer
        .generate_sealed(
            KeyPurpose::RootCa,
            SignatureAlgorithm::EcdsaP384Sha384,
            &passphrase,
        )
        .map_err(|e| format!("cannot generate offline root key: {e}"))?;
    let root = CaCertificate::self_signed_root(&signer, &kid, &args.name, validity)
        .map_err(|e| format!("cannot issue self-signed root certificate: {e}"))?;

    fs::create_dir_all(&args.out_dir)
        .map_err(|e| format!("cannot create {}: {e}", args.out_dir.display()))?;
    let key_path = args.out_dir.join("root-ca.key.plsk");
    let der_path = args.out_dir.join("root-ca.crt.der");
    let pem_path = args.out_dir.join("root-ca.crt.pem");
    let pub_path = args.out_dir.join("root-ca.pub.pem");

    ensure_absent(&[&key_path, &der_path, &pem_path, &pub_path])?;
    write_new(&key_path, &sealed, true)?;
    write_new(&der_path, root.der(), false)?;
    write_new(
        &pem_path,
        encode_pem("CERTIFICATE", root.der()).as_bytes(),
        false,
    )?;
    write_new(
        &pub_path,
        encode_pem("PUBLIC KEY", root.public_key().spki_der()).as_bytes(),
        false,
    )?;

    let summary = json!({
        "ceremony": "root-init",
        "kid": kid.to_string(),
        "spki_sha256": root.public_key().spki_sha256().to_string(),
        "serial": hex_encode(root.serial()),
        "name": root.name(),
        "not_before": root.validity().not_before().to_string(),
        "not_after": root.validity().not_after().to_string(),
        "files": {
            "sealed_key": key_path.display().to_string(),
            "cert_der": der_path.display().to_string(),
            "cert_pem": pem_path.display().to_string(),
            "public_key_pem": pub_path.display().to_string(),
        }
    });
    println!("{summary}");
    Ok(())
}

impl SignIntermediateArgs {
    fn open_signer(&self, passphrase: &[u8]) -> Result<(Box<dyn Signer>, Kid), String> {
        #[cfg(feature = "pkcs11")]
        if let Some(module) = &self.pkcs11_module {
            use palisade_proto::pki::{CryptokiProvider, Pkcs11KeyHandle, Pkcs11Signer};
            let slot = self.pkcs11_slot.ok_or("missing --pkcs11-slot")?;
            let token = self
                .pkcs11_device_label
                .as_deref()
                .ok_or("missing --pkcs11-device-label")?;
            let label = self
                .pkcs11_label
                .as_deref()
                .ok_or("missing --pkcs11-label")?;
            let mut id = Vec::new();
            if let Some(hex) = &self.pkcs11_id {
                if hex.is_empty()
                    || hex.len() % 2 != 0
                    || !hex.bytes().all(|c| c.is_ascii_hexdigit())
                {
                    return Err("--pkcs11-id requires hexadecimal byte pairs".into());
                }
                for pair in hex.as_bytes().as_chunks::<2>().0 {
                    let digits = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
                    id.push(u8::from_str_radix(digits, 16).map_err(|e| e.to_string())?);
                }
            }
            let provider = CryptokiProvider::open(module, slot, token, passphrase)
                .map_err(|e| e.to_string())?;
            let mut signer = Pkcs11Signer::new(provider);
            let kid = signer
                .register(
                    Pkcs11KeyHandle::new(slot, token, label, id),
                    KeyPurpose::RootCa,
                    SignatureAlgorithm::EcdsaP384Sha384,
                )
                .map_err(|e| e.to_string())?;
            return Ok((Box::new(signer), kid));
        }
        let path = self.root_key.as_deref().ok_or("missing --root-key")?;
        let (signer, kid) = load_root_signer(path, passphrase)?;
        Ok((Box::new(signer), kid))
    }
}

fn root_sign_intermediate(args: &SignIntermediateArgs) -> Result<(), String> {
    if args.valid_days == 0 {
        return Err("--valid-days must be at least 1".to_owned());
    }
    if args.subject_public_key.is_none() && args.issuing_passphrase_file.is_none() {
        return Err(
            "provide either --subject-public-key (for an external/HSM key) or --issuing-passphrase-file (to generate a sealed key)"
                .to_owned(),
        );
    }
    if args.root_passphrase_file == Path::new("-")
        && args.issuing_passphrase_file.as_deref() == Some(Path::new("-"))
    {
        return Err(
            "--root-passphrase-file and --issuing-passphrase-file cannot both be stdin (`-`)"
                .to_owned(),
        );
    }
    let now = resolve_now(args.now.as_deref())?;
    let validity = validity_from_days(now, args.valid_days)?;

    let root_pass = read_passphrase(&args.root_passphrase_file)?;
    let (root_signer, root_kid) = args.open_signer(&root_pass)?;
    let root_cert = read_ca_cert(&args.root_cert, KeyPurpose::RootCa)?;
    if root_cert.kid() != root_kid {
        return Err(format!(
            "root certificate key ID {} does not match selected root key {}",
            root_cert.kid(),
            root_kid
        ));
    }

    let (subject_pk, generated_sealed): (PublicKey, Option<Vec<u8>>) =
        if let Some(pk_path) = &args.subject_public_key {
            (read_public_key(pk_path)?, None)
        } else if let Some(pass_path) = &args.issuing_passphrase_file {
            let issuing_pass = read_passphrase(pass_path)?;
            let mut issuing_signer = FileSigner::new();
            let (issuing_kid, sealed) = issuing_signer
                .generate_sealed(
                    KeyPurpose::IssuingCa,
                    SignatureAlgorithm::EcdsaP384Sha384,
                    &issuing_pass,
                )
                .map_err(|e| format!("cannot generate issuing CA key: {e}"))?;
            let pk = issuing_signer
                .public_key(&issuing_kid)
                .ok_or_else(|| "generated issuing CA key vanished".to_owned())?;
            (pk, Some(sealed))
        } else {
            return Err("missing subject key source".to_owned());
        };

    let issuing = CaCertificate::issuing_ca(
        root_signer.as_ref(),
        &root_cert,
        &subject_pk,
        &args.name,
        validity,
    )
    .map_err(|e| format!("cannot sign issuing CA certificate: {e}"))?;

    fs::create_dir_all(&args.out_dir)
        .map_err(|e| format!("cannot create {}: {e}", args.out_dir.display()))?;
    let der_path = args.out_dir.join("issuing-ca.crt.der");
    let pem_path = args.out_dir.join("issuing-ca.crt.pem");
    let pub_path = args.out_dir.join("issuing-ca.pub.pem");
    let key_path = args.out_dir.join("issuing-ca.key.plsk");

    let mut check_paths = vec![der_path.as_path(), pem_path.as_path(), pub_path.as_path()];
    if generated_sealed.is_some() {
        check_paths.push(key_path.as_path());
    }
    ensure_absent(&check_paths)?;

    if let Some(sealed) = &generated_sealed {
        write_new(&key_path, sealed, true)?;
    }
    write_new(&der_path, issuing.der(), false)?;
    write_new(
        &pem_path,
        encode_pem("CERTIFICATE", issuing.der()).as_bytes(),
        false,
    )?;
    write_new(
        &pub_path,
        encode_pem("PUBLIC KEY", issuing.public_key().spki_der()).as_bytes(),
        false,
    )?;

    let summary = json!({
        "ceremony": "sign-intermediate",
        "issuer_kid": root_cert.kid().to_string(),
        "kid": issuing.kid().to_string(),
        "spki_sha256": issuing.public_key().spki_sha256().to_string(),
        "serial": hex_encode(issuing.serial()),
        "name": issuing.name(),
        "not_before": issuing.validity().not_before().to_string(),
        "not_after": issuing.validity().not_after().to_string(),
        "files": {
            "sealed_key": generated_sealed.as_ref().map(|_| key_path.display().to_string()),
            "cert_der": der_path.display().to_string(),
            "cert_pem": pem_path.display().to_string(),
            "public_key_pem": pub_path.display().to_string(),
        }
    });
    println!("{summary}");
    Ok(())
}

fn root_sign_trustset(args: &SignTrustsetArgs) -> Result<(), String> {
    if args.key_valid_days == 0 {
        return Err("--key-valid-days must be at least 1".to_owned());
    }
    if args.passphrase_files.len() != 1 && args.passphrase_files.len() != args.signer_keys.len() {
        return Err(
            "provide either one shared --passphrase-file or one per --signer-key".to_owned(),
        );
    }
    let stdin_count = args
        .passphrase_files
        .iter()
        .filter(|p| p.as_path() == Path::new("-"))
        .count();
    if stdin_count > 1 {
        return Err("--passphrase-file `-` (stdin) may only be used once".to_owned());
    }

    let now = resolve_now(args.now.as_deref())?;
    let key_validity = validity_from_days(now, args.key_valid_days)?;

    let passphrases: Vec<Zeroizing<Vec<u8>>> = args
        .passphrase_files
        .iter()
        .map(|p| read_passphrase(p))
        .collect::<Result<_, _>>()?;

    let mut signer = FileSigner::new();
    let mut signer_kids = Vec::with_capacity(args.signer_keys.len());
    let mut trust_entries: Vec<(PublicKey, KeyPurpose)> = Vec::new();
    for (idx, key_path) in args.signer_keys.iter().enumerate() {
        let pass = passphrases
            .get(idx)
            .or_else(|| passphrases.first())
            .ok_or_else(|| "missing passphrase".to_owned())?;
        let kid = signer
            .add_sealed_file(key_path, pass)
            .map_err(|e| format!("cannot open signer key {}: {e}", key_path.display()))?;
        let purpose = signer
            .purpose(&kid)
            .ok_or_else(|| format!("signer key {} has no purpose", key_path.display()))?;
        if !matches!(purpose, KeyPurpose::RootCa | KeyPurpose::TrustSet) {
            return Err(format!(
                "signer key {} has purpose {purpose}; only root-ca or trust-set keys may sign trust sets",
                key_path.display()
            ));
        }
        let pk = signer
            .public_key(&kid)
            .ok_or_else(|| "signer public key missing".to_owned())?;
        signer_kids.push(kid);
        trust_entries.push((pk, purpose));
    }

    for path in &args.root_keys {
        trust_entries.push((read_public_key_or_cert(path)?, KeyPurpose::RootCa));
    }
    for path in &args.trust_set_keys {
        trust_entries.push((read_public_key_or_cert(path)?, KeyPurpose::TrustSet));
    }

    let mut policy_entries: Vec<(PublicKey, KeyStatus)> = Vec::new();
    for path in &args.policy_keys {
        policy_entries.push((read_public_key(path)?, KeyStatus::Active));
    }
    for path in &args.retiring_policy_keys {
        policy_entries.push((read_public_key(path)?, KeyStatus::Retiring));
    }

    let mut unlock_entries: Vec<(PublicKey, KeyStatus)> = Vec::new();
    for path in &args.unlock_keys {
        unlock_entries.push((read_public_key(path)?, KeyStatus::Active));
    }
    for path in &args.retiring_unlock_keys {
        unlock_entries.push((read_public_key(path)?, KeyStatus::Retiring));
    }

    // Collect every signature algorithm required by the listed keys.
    let mut algs = BTreeSet::from([SignatureAlgorithm::EcdsaP384Sha384]);
    for (pk, _) in policy_entries.iter().chain(unlock_entries.iter()) {
        algs.insert(sig_alg_for_key(pk));
    }
    let alg_vec: Vec<SignatureAlgorithm> = algs.into_iter().collect();

    let mut set = TrustSet::new(args.trust_version, now, &alg_vec)
        .map_err(|e| format!("invalid trust set header: {e}"))?;

    let mut added_trust_kids = BTreeSet::new();
    for (pk, purpose) in trust_entries {
        if added_trust_kids.insert(pk.kid()) {
            let tk = TrustedKey::new(
                pk,
                purpose,
                SignatureAlgorithm::EcdsaP384Sha384,
                KeyStatus::Active,
                key_validity,
            )
            .map_err(|e| format!("invalid trust key: {e}"))?;
            set.add_trust_key(tk)
                .map_err(|e| format!("cannot add trust key: {e}"))?;
        }
    }

    for raw_pin in &args.server_pins {
        let pin = parse_server_pin(raw_pin)?;
        set.add_server_pin(pin)
            .map_err(|e| format!("cannot add server pin: {e}"))?;
    }

    for (pk, status) in policy_entries {
        let alg = sig_alg_for_key(&pk);
        let tk = TrustedKey::new(pk, KeyPurpose::PolicySigning, alg, status, key_validity)
            .map_err(|e| format!("invalid policy key: {e}"))?;
        set.add_policy_key(tk)
            .map_err(|e| format!("cannot add policy key: {e}"))?;
    }

    for (pk, status) in unlock_entries {
        let alg = sig_alg_for_key(&pk);
        let tk = TrustedKey::new(pk, KeyPurpose::UnlockToken, alg, status, key_validity)
            .map_err(|e| format!("invalid unlock key: {e}"))?;
        set.add_unlock_key(tk)
            .map_err(|e| format!("cannot add unlock key: {e}"))?;
    }

    if let (Some(ver), Some(hash_hex)) = (args.update_root_version, &args.update_root_sha256) {
        let sha256 = Sha256Hex::from_str(hash_hex)
            .map_err(|_| "--update-root-sha256 must be 64 lowercase hex digits".to_owned())?;
        set.set_update_root(UpdateRootPointer {
            version: ver,
            sha256,
        });
    }

    let signed = SignedTrustSet::sign(&set, &signer, &signer_kids)
        .map_err(|e| format!("cannot sign trust set: {e}"))?;
    let encoded = signed.encode();

    if let Some(parent) = args.out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    fs::write(&args.out, &encoded)
        .map_err(|e| format!("cannot write {}: {e}", args.out.display()))?;

    let summary = json!({
        "ceremony": "sign-trustset",
        "trust_version": set.trust_version(),
        "issued_at": set.issued_at().to_string(),
        "signed_by": signer_kids.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "trust_key_count": set.trust_keys().count(),
        "server_pin_count": set.server_pins().count(),
        "policy_key_count": set.policy_keys().count(),
        "unlock_key_count": set.unlock_keys().count(),
        "out": args.out.display().to_string(),
    });
    println!("{summary}");
    Ok(())
}

fn keygen(args: &KeygenArgs) -> Result<(), String> {
    ensure_absent(&[args.out_key.as_path(), args.out_public.as_path()])?;
    let purpose: KeyPurpose = args.purpose.into();
    let algorithm: SignatureAlgorithm = args.algorithm.into();
    let passphrase = read_passphrase(&args.passphrase_file)?;

    let mut signer = FileSigner::new();
    let (kid, sealed) = signer
        .generate_sealed(purpose, algorithm, &passphrase)
        .map_err(|e| format!("cannot generate {purpose} key: {e}"))?;
    let public = signer
        .public_key(&kid)
        .ok_or_else(|| "generated key missing public half".to_owned())?;

    for path in [&args.out_key, &args.out_public] {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
    }
    write_new(&args.out_key, &sealed, true)?;
    write_new(
        &args.out_public,
        encode_pem("PUBLIC KEY", public.spki_der()).as_bytes(),
        false,
    )?;

    let summary = json!({
        "ceremony": "keygen",
        "purpose": purpose.label(),
        "algorithm": algorithm.label(),
        "kid": kid.to_string(),
        "spki_sha256": public.spki_sha256().to_string(),
        "files": {
            "sealed_key": args.out_key.display().to_string(),
            "public_key_pem": args.out_public.display().to_string(),
        }
    });
    println!("{summary}");
    Ok(())
}

fn emergency_rotate(args: &EmergencyRotateArgs) -> Result<(), String> {
    let scope = RotateScope::parse(&args.scope)?;
    if args.issuing_valid_days == 0 || args.key_valid_days == 0 || args.crl_valid_days == 0 {
        return Err("validity day flags must be at least 1".to_owned());
    }
    let now = resolve_now(args.now.as_deref())?;

    let root_pass = read_passphrase(&args.root_passphrase_file)?;
    let new_pass = match &args.new_passphrase_file {
        Some(p) if p.as_path() == Path::new("-") && args.root_passphrase_file == Path::new("-") => {
            return Err(
                "--root-passphrase-file and --new-passphrase-file cannot both be stdin (`-`)"
                    .to_owned(),
            );
        }
        Some(p) => read_passphrase(p)?,
        None => Zeroizing::new(root_pass.to_vec()),
    };

    let (root_signer, root_kid) = load_root_signer(&args.root_key, &root_pass)?;
    let root_cert = read_ca_cert(&args.root_cert, KeyPurpose::RootCa)?;
    if root_cert.kid() != root_kid {
        return Err(format!(
            "root certificate key ID {} does not match sealed root key {}",
            root_cert.kid(),
            root_kid
        ));
    }

    let previous_set = match &args.previous_trust_set {
        Some(path) => {
            let bytes = crate::local_file::read_bounded(path, MAX_ENVELOPE_LEN as u64)
                .map_err(|e| format!("cannot read previous trust set {}: {e}", path.display()))?;
            let mut trusted_verifiers = vec![root_cert.public_key().clone()];
            for key_path in &args.previous_trust_keys {
                let pk = read_public_key_or_cert(key_path)?;
                if pk.key_type() != KeyType::P384 {
                    return Err(format!(
                        "--previous-trust-key {} must be a P-384 key",
                        key_path.display()
                    ));
                }
                trusted_verifiers.push(pk);
            }
            Some(verify_previous_trust_set(&bytes, &trusted_verifiers)?)
        }
        None => None,
    };

    let next_version = match (args.trust_version, &previous_set) {
        (Some(v), Some(prev)) if v <= prev.trust_version() => {
            return Err(format!(
                "--trust-version {v} must exceed previous trust_version {}",
                prev.trust_version()
            ));
        }
        (Some(v), _) => v,
        (None, Some(prev)) => prev
            .trust_version()
            .checked_add(1)
            .ok_or_else(|| "trust_version overflow".to_owned())?,
        (None, None) => 1,
    };

    fs::create_dir_all(&args.out_dir)
        .map_err(|e| format!("cannot create {}: {e}", args.out_dir.display()))?;

    let mut compromised_issuing_serial: Option<String> = None;
    let mut compromised_issuing_pin: Option<Sha256Hex> = None;
    let mut new_issuing_kid: Option<String> = None;
    let mut new_issuing_serial: Option<String> = None;
    let mut crl_der_path: Option<PathBuf> = None;

    if scope.issuing {
        let mut issuing_signer = FileSigner::new();
        let (issuing_kid, issuing_sealed) = issuing_signer
            .generate_sealed(
                KeyPurpose::IssuingCa,
                SignatureAlgorithm::EcdsaP384Sha384,
                &new_pass,
            )
            .map_err(|e| format!("cannot generate replacement issuing CA key: {e}"))?;
        let issuing_pk = issuing_signer
            .public_key(&issuing_kid)
            .ok_or_else(|| "replacement issuing CA public key missing".to_owned())?;
        let issuing_validity = validity_from_days(now, args.issuing_valid_days)?;
        let new_issuing = CaCertificate::issuing_ca(
            &root_signer,
            &root_cert,
            &issuing_pk,
            &args.issuing_name,
            issuing_validity,
        )
        .map_err(|e| format!("cannot sign replacement issuing CA certificate: {e}"))?;

        let key_path = args.out_dir.join("issuing-ca.key.plsk");
        let der_path = args.out_dir.join("issuing-ca.crt.der");
        let pem_path = args.out_dir.join("issuing-ca.crt.pem");
        let pub_path = args.out_dir.join("issuing-ca.pub.pem");
        ensure_absent(&[&key_path, &der_path, &pem_path, &pub_path])?;
        write_new(&key_path, &issuing_sealed, true)?;
        write_new(&der_path, new_issuing.der(), false)?;
        write_new(
            &pem_path,
            encode_pem("CERTIFICATE", new_issuing.der()).as_bytes(),
            false,
        )?;
        write_new(
            &pub_path,
            encode_pem("PUBLIC KEY", new_issuing.public_key().spki_der()).as_bytes(),
            false,
        )?;

        new_issuing_kid = Some(new_issuing.kid().to_string());
        new_issuing_serial = Some(hex_encode(new_issuing.serial()));

        let mut revoked_entries = Vec::new();
        if let Some(old_cert_path) = &args.compromised_issuing_cert {
            let old_ca = read_ca_cert(old_cert_path, KeyPurpose::IssuingCa)?;
            compromised_issuing_serial = Some(hex_encode(old_ca.serial()));
            compromised_issuing_pin = Some(old_ca.public_key().spki_sha256());
            revoked_entries.push(Revoked {
                serial: old_ca.serial().to_vec(),
                revoked_at: now,
                reason: Some(RevocationReason::CaCompromise),
            });
        }
        let next_update = add_days(now, i64::from(args.crl_valid_days))?;
        let crl_der = revocation_list(
            &root_signer,
            &root_cert,
            args.crl_number,
            now,
            next_update,
            &revoked_entries,
        )
        .map_err(|e| format!("cannot sign root revocation list: {e}"))?;
        let crl_path = args.out_dir.join("revocation-list.crl.der");
        let crl_pem_path = args.out_dir.join("revocation-list.crl.pem");
        ensure_absent(&[&crl_path, &crl_pem_path])?;
        write_new(&crl_path, &crl_der, false)?;
        write_new(
            &crl_pem_path,
            encode_pem("X509 CRL", &crl_der).as_bytes(),
            false,
        )?;
        crl_der_path = Some(crl_path);
    }

    let key_validity = validity_from_days(now, args.key_valid_days)?;
    let mut new_policy_key: Option<TrustedKey> = None;
    let mut revoked_policy_kids: Vec<String> = Vec::new();
    if scope.policy {
        if let Some(prev) = &previous_set {
            revoked_policy_kids = prev.policy_keys().map(|k| k.kid().to_string()).collect();
        }
        let mut policy_signer = FileSigner::new();
        let (kid, sealed) = policy_signer
            .generate_sealed(
                KeyPurpose::PolicySigning,
                SignatureAlgorithm::EcdsaP384Sha384,
                &new_pass,
            )
            .map_err(|e| format!("cannot generate replacement policy-signing key: {e}"))?;
        let pk = policy_signer
            .public_key(&kid)
            .ok_or_else(|| "replacement policy public key missing".to_owned())?;
        let key_path = args.out_dir.join("policy-signing.key.plsk");
        let pub_path = args.out_dir.join("policy-signing.pub.pem");
        ensure_absent(&[&key_path, &pub_path])?;
        write_new(&key_path, &sealed, true)?;
        write_new(
            &pub_path,
            encode_pem("PUBLIC KEY", pk.spki_der()).as_bytes(),
            false,
        )?;
        new_policy_key = Some(
            TrustedKey::new(
                pk,
                KeyPurpose::PolicySigning,
                SignatureAlgorithm::EcdsaP384Sha384,
                KeyStatus::Active,
                key_validity,
            )
            .map_err(|e| format!("cannot build replacement policy key entry: {e}"))?,
        );
    }

    let mut new_unlock_key: Option<TrustedKey> = None;
    let mut revoked_unlock_kids: Vec<String> = Vec::new();
    if scope.unlock {
        if let Some(prev) = &previous_set {
            revoked_unlock_kids = prev.unlock_keys().map(|k| k.kid().to_string()).collect();
        }
        let mut unlock_signer = FileSigner::new();
        let (kid, sealed) = unlock_signer
            .generate_sealed(
                KeyPurpose::UnlockToken,
                SignatureAlgorithm::EcdsaP384Sha384,
                &new_pass,
            )
            .map_err(|e| format!("cannot generate replacement unlock-token key: {e}"))?;
        let pk = unlock_signer
            .public_key(&kid)
            .ok_or_else(|| "replacement unlock public key missing".to_owned())?;
        let key_path = args.out_dir.join("unlock-token.key.plsk");
        let pub_path = args.out_dir.join("unlock-token.pub.pem");
        ensure_absent(&[&key_path, &pub_path])?;
        write_new(&key_path, &sealed, true)?;
        write_new(
            &pub_path,
            encode_pem("PUBLIC KEY", pk.spki_der()).as_bytes(),
            false,
        )?;
        new_unlock_key = Some(
            TrustedKey::new(
                pk,
                KeyPurpose::UnlockToken,
                SignatureAlgorithm::EcdsaP384Sha384,
                KeyStatus::Active,
                key_validity,
            )
            .map_err(|e| format!("cannot build replacement unlock key entry: {e}"))?,
        );
    }

    // Build replacement trust set preserving unaffected material from previous.
    let mut algs = BTreeSet::from([SignatureAlgorithm::EcdsaP384Sha384]);
    if let Some(prev) = &previous_set {
        for alg in prev.algorithms() {
            algs.insert(alg);
        }
    }
    let alg_vec: Vec<SignatureAlgorithm> = algs.into_iter().collect();
    let mut next_set = TrustSet::new(next_version, now, &alg_vec)
        .map_err(|e| format!("cannot create replacement trust set: {e}"))?;

    // Always list the offline root as a trust key; carry forward other trust keys.
    let mut trust_kids_added = BTreeSet::new();
    if let Some(prev) = &previous_set {
        for key in prev.trust_keys() {
            if trust_kids_added.insert(key.kid()) {
                next_set
                    .add_trust_key(key.clone())
                    .map_err(|e| format!("cannot carry forward trust key: {e}"))?;
            }
        }
    }
    if trust_kids_added.insert(root_cert.kid()) {
        let root_tk = TrustedKey::new(
            root_cert.public_key().clone(),
            KeyPurpose::RootCa,
            SignatureAlgorithm::EcdsaP384Sha384,
            KeyStatus::Active,
            root_cert.validity(),
        )
        .map_err(|e| format!("cannot add root trust key: {e}"))?;
        next_set
            .add_trust_key(root_tk)
            .map_err(|e| format!("cannot add root trust key: {e}"))?;
    }

    // Server pins: carry forward non-compromised pins and ensure root pin stays present.
    let mut pins = BTreeSet::new();
    if let Some(prev) = &previous_set {
        for pin in prev.server_pins() {
            if Some(*pin) != compromised_issuing_pin {
                pins.insert(*pin);
            }
        }
    }
    pins.insert(root_cert.public_key().spki_sha256());
    for pin in pins {
        next_set
            .add_server_pin(pin)
            .map_err(|e| format!("cannot add server pin: {e}"))?;
    }

    if let Some(new_policy) = &new_policy_key {
        next_set
            .add_policy_key(new_policy.clone())
            .map_err(|e| format!("cannot add new policy key: {e}"))?;
    } else if let Some(prev) = &previous_set {
        for key in prev.policy_keys() {
            next_set
                .add_policy_key(key.clone())
                .map_err(|e| format!("cannot preserve policy key: {e}"))?;
        }
    }

    if let Some(new_unlock) = &new_unlock_key {
        next_set
            .add_unlock_key(new_unlock.clone())
            .map_err(|e| format!("cannot add new unlock key: {e}"))?;
    } else if let Some(prev) = &previous_set {
        for key in prev.unlock_keys() {
            next_set
                .add_unlock_key(key.clone())
                .map_err(|e| format!("cannot preserve unlock key: {e}"))?;
        }
    }

    if let Some(pointer) = previous_set.as_ref().and_then(TrustSet::update_root) {
        next_set.set_update_root(pointer);
    }

    let signed_trust = SignedTrustSet::sign(&next_set, &root_signer, &[root_kid])
        .map_err(|e| format!("cannot sign replacement trust set: {e}"))?;
    let trust_path = args.out_dir.join(format!("trust-set.v{next_version}.bin"));
    let report_path = args.out_dir.join("emergency-rotation-report.json");
    ensure_absent(&[&trust_path, &report_path])?;
    write_new(&trust_path, &signed_trust.encode(), false)?;

    let report = json!({
        "ceremony": "emergency-rotate",
        "scope": scope.labels(),
        "root_kid": root_kid.to_string(),
        "trust_version": next_version,
        "issued_at": now.to_string(),
        "force_device_renewal_campaign": scope.issuing,
        "revoked": {
            "issuing_ca_serial": compromised_issuing_serial,
            "policy_kids": revoked_policy_kids,
            "unlock_kids": revoked_unlock_kids,
        },
        "generated": {
            "issuing_ca_kid": new_issuing_kid,
            "issuing_ca_serial": new_issuing_serial,
            "policy_kid": new_policy_key.as_ref().map(|k| k.kid().to_string()),
            "unlock_kid": new_unlock_key.as_ref().map(|k| k.kid().to_string()),
        },
        "files": {
            "trust_set": trust_path.display().to_string(),
            "crl_der": crl_der_path.map(|p| p.display().to_string()),
            "report": report_path.display().to_string(),
        }
    });
    let report_bytes =
        serde_json::to_vec_pretty(&report).map_err(|e| format!("cannot encode report: {e}"))?;
    write_new(&report_path, &report_bytes, false)?;
    println!("{report}");
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn resolve_now(override_ts: Option<&str>) -> Result<Timestamp, String> {
    match override_ts {
        None => Ok(SystemClock.now()),
        Some(raw) => {
            if let Ok(ts) = Timestamp::from_str(raw) {
                return Ok(ts);
            }
            // Accept whole-second RFC 3339 UTC strings (`YYYY-MM-DDTHH:MM:SSZ`).
            if let Some(prefix) = raw.strip_suffix('Z')
                && !prefix.contains('.')
            {
                let normalised = format!("{prefix}.000000Z");
                if let Ok(ts) = Timestamp::from_str(&normalised) {
                    return Ok(ts);
                }
            }
            Err(format!(
                "--now {raw:?} must be RFC 3339 UTC (for example 2026-12-01T00:00:00Z)"
            ))
        }
    }
}

fn add_days(base: Timestamp, days: i64) -> Result<Timestamp, String> {
    let delta = days
        .checked_mul(MICROS_PER_DAY)
        .ok_or_else(|| "validity duration overflow".to_owned())?;
    base.unix_micros()
        .checked_add(delta)
        .and_then(Timestamp::from_unix_micros)
        .ok_or_else(|| "validity timestamp is out of range".to_owned())
}

fn validity_from_days(now: Timestamp, days: u32) -> Result<Validity, String> {
    let not_after = add_days(now, i64::from(days))?;
    Validity::new(now, not_after).map_err(|e| format!("invalid validity window: {e}"))
}

fn read_passphrase(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut raw = Zeroizing::new(Vec::new());
    if path == Path::new("-") {
        std::io::stdin()
            .take(MAX_PASSPHRASE_BYTES.saturating_add(1) as u64)
            .read_to_end(&mut raw)
            .map_err(|e| format!("cannot read passphrase from stdin: {e}"))?;
    } else {
        let file = fs::File::open(path)
            .map_err(|e| format!("cannot read passphrase file {}: {e}", path.display()))?;
        file.take(MAX_PASSPHRASE_BYTES.saturating_add(1) as u64)
            .read_to_end(&mut raw)
            .map_err(|e| format!("cannot read passphrase file {}: {e}", path.display()))?;
    }
    if raw.len() > MAX_PASSPHRASE_BYTES {
        return Err("passphrase exceeds 4 KiB maximum".to_owned());
    }
    while matches!(raw.last(), Some(b'\n' | b'\r')) {
        let _ = raw.pop();
    }
    if raw.is_empty() {
        return Err("passphrase must not be empty".to_owned());
    }
    Ok(raw)
}

fn load_root_signer(
    path: &Path,
    passphrase: &[u8],
) -> Result<(FileSigner, palisade_proto::pki::Kid), String> {
    let bytes = read_bounded(path, MAX_CERT_FILE_BYTES)?;
    let header = decode_header(&bytes)
        .map_err(|e| format!("invalid sealed root key {}: {e}", path.display()))?;
    if header.purpose != KeyPurpose::RootCa {
        return Err(format!(
            "key {} has purpose {}, expected root-ca",
            path.display(),
            header.purpose
        ));
    }
    FileSigner::open_bytes(&bytes, passphrase)
        .map_err(|e| format!("cannot open sealed root key {}: {e}", path.display()))
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() > limit {
        return Err(format!("{}: exceeds {limit} byte limit", path.display()));
    }
    Ok(bytes)
}

fn decode_pem_or_der(bytes: &[u8], label: &str) -> Result<Vec<u8>, String> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    if let Ok(text) = std::str::from_utf8(bytes)
        && text.contains(&begin)
    {
        let body: String = text
            .lines()
            .skip_while(|l| !l.trim().starts_with(&begin))
            .skip(1)
            .take_while(|l| !l.trim().starts_with(&end))
            .map(str::trim)
            .collect();
        return base64::engine::general_purpose::STANDARD
            .decode(body.as_bytes())
            .map_err(|_| format!("invalid {label} PEM encoding"));
    }
    Ok(bytes.to_vec())
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(line));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn read_ca_cert(path: &Path, purpose: KeyPurpose) -> Result<CaCertificate, String> {
    let raw = read_bounded(path, MAX_CERT_FILE_BYTES)?;
    let der =
        decode_pem_or_der(&raw, "CERTIFICATE").map_err(|e| format!("{}: {e}", path.display()))?;
    CaCertificate::from_der(&der, purpose).map_err(|e| format!("{}: {e}", path.display()))
}

fn read_public_key(path: &Path) -> Result<PublicKey, String> {
    let raw = read_bounded(path, MAX_CERT_FILE_BYTES)?;
    let der =
        decode_pem_or_der(&raw, "PUBLIC KEY").map_err(|e| format!("{}: {e}", path.display()))?;
    PublicKey::from_spki_der(&der).map_err(|e| format!("{}: {e}", path.display()))
}

fn read_public_key_or_cert(path: &Path) -> Result<PublicKey, String> {
    if let Ok(pk) = read_public_key(path) {
        return Ok(pk);
    }
    let cert = read_ca_cert(path, KeyPurpose::RootCa)?;
    Ok(cert.public_key().clone())
}

fn parse_server_pin(value: &str) -> Result<Sha256Hex, String> {
    if let Ok(hex) = Sha256Hex::from_str(value) {
        return Ok(hex);
    }
    let pk = read_public_key_or_cert(Path::new(value))?;
    Ok(pk.spki_sha256())
}

const fn sig_alg_for_key(pk: &PublicKey) -> SignatureAlgorithm {
    match pk.key_type() {
        KeyType::P384 => SignatureAlgorithm::EcdsaP384Sha384,
        KeyType::Ed25519 => SignatureAlgorithm::Ed25519,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        if let Some(&hi) = DIGITS.get(usize::from(b >> 4)) {
            out.push(char::from(hi));
        }
        if let Some(&lo) = DIGITS.get(usize::from(b & 0x0f)) {
            out.push(char::from(lo));
        }
    }
    out
}

fn ensure_absent(paths: &[&Path]) -> Result<(), String> {
    for path in paths {
        if path.exists() {
            return Err(format!(
                "{} already exists; refusing to overwrite",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Decodes and cryptographically verifies a previous `SignedTrustSet` envelope
/// in [`Domain::TrustSet`] against offline-trusted verifier public keys (the
/// offline root CA key plus any explicitly supplied `--previous-trust-key`).
fn verify_previous_trust_set(
    bytes: &[u8],
    trusted_verifiers: &[PublicKey],
) -> Result<TrustSet, String> {
    let envelope = SignedTrustSet::decode(bytes)
        .map_err(|e| format!("invalid previous trust set envelope: {e}"))?;
    let mut verified = false;
    for sig in envelope.signatures() {
        let Some(key) = trusted_verifiers.iter().find(|k| k.kid() == sig.kid()) else {
            continue;
        };
        if !key.verify(
            sig.algorithm(),
            Domain::TrustSet,
            envelope.payload(),
            sig.bytes(),
        ) {
            return Err(format!(
                "previous trust set has an invalid signature for trusted key {}",
                sig.kid()
            ));
        }
        verified = true;
    }
    if !verified {
        return Err(
            "previous trust set is not signed by the offline root CA or any --previous-trust-key"
                .to_owned(),
        );
    }
    TrustSet::decode(envelope.payload())
        .map_err(|e| format!("invalid previous trust set payload: {e}"))
}

/// Creates a new file without overwriting an existing one; secret files are
/// created with owner-only permissions (`0600` on Unix, owner-only DACL on
/// Windows).
fn write_new(path: &Path, bytes: &[u8], secret: bool) -> Result<(), String> {
    use std::io::Write as _;
    #[cfg(windows)]
    if secret {
        use palisade_fileid::file_security::{create_file_with_sddl, process_user_sid};
        let sid = process_user_sid().map_err(|e| {
            format!(
                "cannot determine process user SID for {}: {e}",
                path.display()
            )
        })?;
        let sddl = format!("O:{sid}D:P(A;;FA;;;{sid})");
        let mut file = create_file_with_sddl(path, &sddl)
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        return file
            .write_all(bytes)
            .map_err(|e| format!("cannot write {}: {e}", path.display()));
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = secret;
    options
        .open(path)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::pki::SoftwareSigner;

    fn sample_trust_set(root_pk: &PublicKey, now: Timestamp) -> TrustSet {
        let mut set = TrustSet::new(1, now, &[SignatureAlgorithm::EcdsaP384Sha384]).unwrap();
        let validity = validity_from_days(now, 365).unwrap();
        let root_tk = TrustedKey::new(
            root_pk.clone(),
            KeyPurpose::RootCa,
            SignatureAlgorithm::EcdsaP384Sha384,
            KeyStatus::Active,
            validity,
        )
        .unwrap();
        set.add_trust_key(root_tk).unwrap();
        set.add_server_pin(root_pk.spki_sha256()).unwrap();
        set
    }

    #[test]
    fn previous_trust_set_requires_valid_signature_from_trusted_key() {
        let now = resolve_now(Some("2026-12-01T00:00:00Z")).unwrap();
        let mut root_signer = SoftwareSigner::new();
        let root_kid = root_signer
            .generate(KeyPurpose::RootCa, SignatureAlgorithm::EcdsaP384Sha384)
            .unwrap();
        let root_pk = root_signer.public_key(&root_kid).unwrap();

        let mut online_signer = SoftwareSigner::new();
        let online_kid = online_signer
            .generate(KeyPurpose::TrustSet, SignatureAlgorithm::EcdsaP384Sha384)
            .unwrap();
        let online_pk = online_signer.public_key(&online_kid).unwrap();

        let set = sample_trust_set(&root_pk, now);

        // 1. Root-signed envelope verifies against root_pk.
        let root_signed = SignedTrustSet::sign(&set, &root_signer, &[root_kid])
            .unwrap()
            .encode();
        let verified =
            verify_previous_trust_set(&root_signed, std::slice::from_ref(&root_pk)).unwrap();
        assert_eq!(verified.trust_version(), 1);

        // 2. Tampering with a signature byte is rejected.
        let mut tampered_sig = root_signed.clone();
        *tampered_sig.last_mut().unwrap() ^= 0xFF;
        let err =
            verify_previous_trust_set(&tampered_sig, std::slice::from_ref(&root_pk)).unwrap_err();
        assert!(err.contains("invalid signature"), "{err}");

        // 3. Online-signed envelope is rejected when only root_pk is trusted...
        let online_signed = SignedTrustSet::sign(&set, &online_signer, &[online_kid])
            .unwrap()
            .encode();
        let err =
            verify_previous_trust_set(&online_signed, std::slice::from_ref(&root_pk)).unwrap_err();
        assert!(err.contains("not signed by"), "{err}");

        // 4. ...but accepted when online_pk is explicitly supplied via --previous-trust-key.
        let verified = verify_previous_trust_set(&online_signed, &[root_pk, online_pk]).unwrap();
        assert_eq!(verified.trust_version(), 1);
    }
}
