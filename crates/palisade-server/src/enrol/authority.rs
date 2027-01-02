//! The certificate authority the server issues device certificates from
//! (#223, #224): the issuing CA, the root it chains to, and the signed trust
//! set agents receive.
//!
//! [`Authority::generate`] builds a throwaway hierarchy in memory: a root,
//! an issuing CA, a trust set signed by the root that pins the root as the
//! server CA, and a server TLS certificate for the given names from the
//! same issuing CA. It is for development (`palisade-server dev-pki`) and
//! tests only. A production server loads its issuing CA, root certificate,
//! signed trust set, and optional policy/unlock signing keys from offline
//! ceremony artifacts via [`Authority::load`] (#15, #224) and never holds the
//! root private key.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use palisade_proto::events::{DnsName, HostId, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::issue::{
    CaCertificate, IssueError, LeafCertificate, Revoked, revocation_list,
};
use palisade_proto::pki::leaf_key::{self, LeafKey, Pkcs8};
use palisade_proto::pki::{
    KeyPurpose, KeyStatus, Kid, PublicKey, SignatureAlgorithm, SignedTrustSet, Signer,
    SkewTolerance, SoftwareSigner, TrustAnchor, TrustSet, TrustedKey, Validity,
};

const MICROS_PER_DAY: i64 = 86_400 * 1_000_000;
const MAX_KEY_FILE: usize = 64 * 1024;
const MAX_TRUST_SET_FILE: u64 = palisade_proto::pki::trust_set::MAX_ENVELOPE_LEN as u64;

/// Ceremony CA artifacts loaded by a production server (#15, #223, #224).
///
/// The root private key is never loaded or needed online: the server holds
/// only the public root certificate, the issuing CA certificate and private
/// key, the signed trust set, and optional policy / unlock signing keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityFiles {
    /// PEM root CA certificate (public).
    pub root_cert_file: PathBuf,
    /// PEM issuing CA certificate (public).
    pub issuing_cert_file: PathBuf,
    /// PEM PKCS#8 P-384 issuing CA private key (secret file).
    pub issuing_key_file: PathBuf,
    /// Binary signed trust-set envelope signed by the offline root or trust key.
    pub trust_set_file: PathBuf,
    /// Optional PEM PKCS#8 P-384 policy-signing key (secret file).
    pub policy_key_file: Option<PathBuf>,
    /// Optional PEM PKCS#8 P-384 break-glass unlock-token key (secret file).
    pub unlock_key_file: Option<PathBuf>,
}

/// The issuing CA and what goes with it.
pub struct Authority {
    signer: SoftwareSigner,
    policy_kid: Option<Kid>,
    unlock_kid: Option<Kid>,
    root: CaCertificate,
    issuing: CaCertificate,
    trust_set: Arc<[u8]>,
    trust_version: u64,
    pub(super) update_root: Option<palisade_proto::pki::UpdateRootPointer>,
}

/// A development hierarchy: the authority plus the server's TLS identity.
pub struct DevPki {
    /// The authority.
    pub authority: Authority,
    /// The server certificate chain, DER, leaf first.
    pub server_chain: Vec<Vec<u8>>,
    /// The server TLS key's PKCS#8 document.
    pub server_key: Pkcs8,
    /// The `unlock-token` key's PKCS#8 document (P-384). The trust set
    /// lists its public key, so agents accept break-glass tokens it signs
    /// (#222). The development server writes it beside its TLS files for
    /// `palisade-server dev-unlock`.
    pub unlock_key: Pkcs8,
}

impl fmt::Debug for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authority")
            .field("root", &self.root.kid())
            .field("issuing", &self.issuing.kid())
            .field("trust_version", &self.trust_version)
            .finish()
    }
}

/// Building the authority failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityError(pub String);

impl fmt::Display for AuthorityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AuthorityError {}

fn err(what: &str) -> impl Fn(&dyn fmt::Display) -> AuthorityError + '_ {
    move |e| AuthorityError(format!("{what}: {e}"))
}

fn days(now: Timestamp, from: i64, to: i64) -> Result<Validity, AuthorityError> {
    let at = |d: i64| {
        Timestamp::from_unix_micros(now.unix_micros().saturating_add(d * MICROS_PER_DAY))
            .ok_or_else(|| AuthorityError("a validity bound is out of range".to_owned()))
    };
    Validity::new(at(from)?, at(to)?).map_err(|e| err("validity")(&e))
}

impl Authority {
    /// A fresh development hierarchy at `now`, with a server certificate for
    /// `server_names`.
    ///
    /// # Errors
    ///
    /// [`AuthorityError`] if key generation or issuance fails.
    pub fn generate(now: Timestamp, server_names: &[DnsName]) -> Result<DevPki, AuthorityError> {
        Self::generate_with_update_root(now, server_names, None)
    }

    pub(super) fn generate_with_update_root(
        now: Timestamp,
        server_names: &[DnsName],
        update_root: Option<palisade_proto::pki::UpdateRootPointer>,
    ) -> Result<DevPki, AuthorityError> {
        let p384 = SignatureAlgorithm::EcdsaP384Sha384;
        let mut signer = SoftwareSigner::new();
        let root_kid = signer
            .generate(KeyPurpose::RootCa, p384)
            .map_err(|e| err("root key")(&e))?;
        let issuing_kid = signer
            .generate(KeyPurpose::IssuingCa, p384)
            .map_err(|e| err("issuing key")(&e))?;
        let policy_kid = signer
            .generate(KeyPurpose::PolicySigning, p384)
            .map_err(|e| err("policy key")(&e))?;
        // Generated outside the signer so the development server can keep
        // a copy for `dev-unlock`; production servers have no such key yet.
        let unlock_key = leaf_key::generate_pkcs8(p384).map_err(|e| err("unlock key")(&e))?;
        let unlock_kid = signer
            .import_pkcs8(KeyPurpose::UnlockToken, p384, unlock_key.expose())
            .map_err(|e| err("unlock key")(&e))?;
        let root = CaCertificate::self_signed_root(
            &signer,
            &root_kid,
            "Palisade Development Root",
            days(now, -1, 3650)?,
        )
        .map_err(|e| err("root certificate")(&e))?;
        let issuing_key = signer
            .public_key(&issuing_kid)
            .ok_or_else(|| AuthorityError("the issuing key vanished".to_owned()))?;
        let issuing = CaCertificate::issuing_ca(
            &signer,
            &root,
            &issuing_key,
            "Palisade Development Issuing CA",
            days(now, -1, 1825)?,
        )
        .map_err(|e| err("issuing certificate")(&e))?;

        let mut set = TrustSet::new(1, now, &[p384]).map_err(|e| err("trust set")(&e))?;
        if let Some(pointer) = update_root {
            set.set_update_root(pointer);
        }
        set.add_trust_key(
            TrustedKey::new(
                root.public_key().clone(),
                KeyPurpose::RootCa,
                p384,
                KeyStatus::Active,
                root.validity(),
            )
            .map_err(|e| err("trust set")(&e))?,
        )
        .map_err(|e| err("trust set")(&e))?;
        set.add_server_pin(root.public_key().spki_sha256())
            .map_err(|e| err("trust set")(&e))?;
        let policy_key = signer
            .public_key(&policy_kid)
            .ok_or_else(|| AuthorityError("the policy key vanished".to_owned()))?;
        set.add_policy_key(
            TrustedKey::new(
                policy_key,
                KeyPurpose::PolicySigning,
                p384,
                KeyStatus::Active,
                days(now, -1, 365)?,
            )
            .map_err(|e| err("trust set")(&e))?,
        )
        .map_err(|e| err("trust set")(&e))?;
        let unlock_public = signer
            .public_key(&unlock_kid)
            .ok_or_else(|| AuthorityError("the unlock key vanished".to_owned()))?;
        set.add_unlock_key(
            TrustedKey::new(
                unlock_public,
                KeyPurpose::UnlockToken,
                p384,
                KeyStatus::Active,
                days(now, -1, 365)?,
            )
            .map_err(|e| err("trust set")(&e))?,
        )
        .map_err(|e| err("trust set")(&e))?;
        let trust_set = SignedTrustSet::sign(&set, &signer, &[root_kid])
            .map_err(|e| err("trust set")(&e))?
            .encode();

        let authority = Self {
            signer,
            policy_kid: Some(policy_kid),
            unlock_kid: Some(unlock_kid),
            root,
            issuing,
            trust_set: Arc::from(trust_set),
            trust_version: 1,
            update_root,
        };
        let (server_key, server_pkcs8) = LeafKey::generate().map_err(|e| err("server key")(&e))?;
        let server = LeafCertificate::server(
            &authority.signer,
            &authority.issuing,
            server_key.public_key(),
            server_names,
            days(now, -1, 365)?,
        )
        .map_err(|e| err("server certificate")(&e))?;
        // The root goes in the chain too: agents pin it by its key hash and
        // anchor the chain on the copy the server sends (#223).
        let server_chain = vec![
            server.der().to_vec(),
            authority.issuing.der().to_vec(),
            authority.root.der().to_vec(),
        ];
        Ok(DevPki {
            authority,
            server_chain,
            server_key: server_pkcs8,
            unlock_key,
        })
    }

    /// Loads the production issuing CA, root CA certificate, signed trust set
    /// and optional policy/unlock signing keys from ceremony files (#15, #223,
    /// #224).
    ///
    /// The offline root private key is never loaded. The issuing private key
    /// must match the public key in `issuing_cert_file`, and `trust_set_file`
    /// must verify against `root_cert_file` at `now`.
    ///
    /// # Errors
    ///
    /// [`AuthorityError`] if any file cannot be read, fails permission checks,
    /// has mismatched keys, or carries an invalid trust set.
    pub fn load(files: &AuthorityFiles, now: Timestamp) -> Result<Self, AuthorityError> {
        let p384 = SignatureAlgorithm::EcdsaP384Sha384;
        let root_der = read_single_cert(&files.root_cert_file, "root CA certificate")?;
        let root = CaCertificate::from_der(root_der, KeyPurpose::RootCa)
            .map_err(|e| err("root CA certificate")(&e))?;

        let issuing_der = read_single_cert(&files.issuing_cert_file, "issuing CA certificate")?;
        let issuing = CaCertificate::from_der(issuing_der, KeyPurpose::IssuingCa)
            .map_err(|e| err("issuing CA certificate")(&e))?;

        let mut signer = SoftwareSigner::new();
        let issuing_pkcs8 = read_pkcs8_pem(&files.issuing_key_file)?;
        let issuing_kid = signer
            .import_pkcs8(KeyPurpose::IssuingCa, p384, issuing_pkcs8.expose())
            .map_err(|e| err("issuing CA key")(&e))?;
        if issuing_kid != issuing.kid() {
            return Err(AuthorityError(format!(
                "{} does not match the public key in {}",
                files.issuing_key_file.display(),
                files.issuing_cert_file.display()
            )));
        }

        let policy_kid = match &files.policy_key_file {
            Some(path) => {
                let key = read_pkcs8_pem(path)?;
                Some(
                    signer
                        .import_pkcs8(KeyPurpose::PolicySigning, p384, key.expose())
                        .map_err(|e| err("policy signing key")(&e))?,
                )
            }
            None => None,
        };

        let unlock_kid = match &files.unlock_key_file {
            Some(path) => {
                let key = read_pkcs8_pem(path)?;
                Some(
                    signer
                        .import_pkcs8(KeyPurpose::UnlockToken, p384, key.expose())
                        .map_err(|e| err("unlock token key")(&e))?,
                )
            }
            None => None,
        };

        let trust_bytes = read_bounded_file(&files.trust_set_file, MAX_TRUST_SET_FILE)?;
        let mut anchor = TrustAnchor::new(root.public_key().clone(), SkewTolerance::DEFAULT)
            .map_err(|e| err("root trust anchor")(&e))?;
        let accepted = anchor
            .accept(&trust_bytes, now)
            .map_err(|e| err("signed trust set")(&e))?;
        let trust_version = accepted.trust_version();

        Ok(Self {
            signer,
            policy_kid,
            unlock_kid,
            root,
            issuing,
            trust_set: Arc::from(trust_bytes),
            trust_version,
            update_root: accepted.update_root(),
        })
    }

    /// Issues a device certificate for `key`, valid from `now` for
    /// `lifetime_days` (1 to 90).
    ///
    /// # Errors
    ///
    /// [`IssueError`] from issuance.
    pub fn issue_device(
        &self,
        key: &PublicKey,
        device: HostId,
        tenant: TenantId,
        now: Timestamp,
        lifetime_days: u16,
    ) -> Result<LeafCertificate, IssueError> {
        let validity =
            days(now, 0, i64::from(lifetime_days)).map_err(|_| IssueError::TimeOutOfRange)?;
        LeafCertificate::device(&self.signer, &self.issuing, key, device, tenant, validity)
    }

    /// Signs an X.509 certificate revocation list (CRL) with the issuing CA
    /// key for relay synchronisation (#223, #224).
    ///
    /// # Errors
    ///
    /// [`IssueError`] if CRL encoding or signing fails.
    pub fn issue_crl(
        &self,
        crl_number: u64,
        this_update: Timestamp,
        next_update: Timestamp,
        revoked: &[Revoked],
    ) -> Result<Vec<u8>, IssueError> {
        revocation_list(
            &self.signer,
            &self.issuing,
            crl_number,
            this_update,
            next_update,
            revoked,
        )
    }

    /// Signs a canonical policy bundle with the policy key the trust set
    /// lists, as the envelope agents store (#325).
    ///
    /// # Errors
    ///
    /// [`AuthorityError`] if no policy signing key is loaded, the bundle is
    /// not canonical, or signing fails.
    pub fn sign_policy(&self, bundle: &[u8]) -> Result<Vec<u8>, AuthorityError> {
        let kid = self
            .policy_kid
            .ok_or_else(|| AuthorityError("no policy signing key is configured".to_owned()))?;
        palisade_proto::policy_bundle::envelope::Envelope::sign_bundle(bundle, &self.signer, &[kid])
            .map(|e| e.encode())
            .map_err(|e| err("policy bundle")(&e))
    }

    /// Compiles and signs a lockdown policy bundle served exclusively to
    /// quarantined devices (#223). Enforces strict block-unknown mode with no
    /// permissive allow rules.
    ///
    /// # Errors
    ///
    /// [`AuthorityError`] if no policy signing key is loaded or compilation
    /// fails.
    pub fn sign_quarantine_lockdown_policy(
        &self,
        tenant: TenantId,
        group: Uuid7,
        now: Timestamp,
    ) -> Result<super::store::Published, AuthorityError> {
        let version = u64::from(u32::MAX);
        let compiled = fixed_policy(tenant, group, true, version, now)?;
        let envelope = self.sign_policy(&compiled.bytes)?;
        Ok(super::store::Published {
            version,
            bundle_hash: palisade_proto::policy_bundle::content_hash(&compiled.bytes),
            envelope: Arc::from(envelope),
        })
    }

    /// A bundle with no rules: enforcing, for a quarantined device, or in
    /// audit mode, for a device whose group has no policy. The caller sets
    /// its target and version.
    pub(crate) fn fixed_bundle(
        &self,
        tenant: TenantId,
        quarantine: bool,
        now: Timestamp,
    ) -> Result<palisade_policy::bundle::PolicyBundle, AuthorityError> {
        fixed_policy(tenant, tenant.0, quarantine, 1, now).map(|c| c.bundle)
    }

    /// Whether a policy-signing key is loaded in this authority.
    #[must_use]
    pub const fn can_sign_policy(&self) -> bool {
        self.policy_kid.is_some()
    }

    /// Signs a server command payload under `Domain::Command` with the
    /// tenant's active signing key listed in the trust set (#62).
    ///
    /// # Errors
    ///
    /// [`AuthorityError`] if the payload fails validation or signing fails.
    pub fn sign_command(
        &self,
        payload: &palisade_proto::comms::commands::CommandPayload,
    ) -> Result<palisade_proto::comms::commands::CommandEnvelope, AuthorityError> {
        let kid = self
            .policy_kid
            .ok_or_else(|| AuthorityError("authority has no policy signing key".to_owned()))?;
        palisade_proto::comms::commands::CommandEnvelope::sign(payload, &self.signer, &[kid])
            .map_err(|e| err("signed command")(&e))
    }

    /// The chain to send with a device certificate: the issuing CA.
    #[must_use]
    pub fn chain(&self) -> Vec<Vec<u8>> {
        vec![self.issuing.der().to_vec()]
    }

    /// The root certificate, DER: what the agent listener's client CA
    /// bundle and the agent's trust anchor are built from.
    #[must_use]
    pub fn root_der(&self) -> &[u8] {
        self.root.der()
    }

    /// The issuing CA certificate, DER.
    #[must_use]
    pub fn issuing_der(&self) -> &[u8] {
        self.issuing.der()
    }

    /// The root key, which signs trust sets and whose SPKI hash agents are
    /// installed with.
    #[must_use]
    pub fn root_key(&self) -> &PublicKey {
        self.root.public_key()
    }

    /// The current signed trust set.
    #[must_use]
    pub fn trust_set(&self) -> Arc<[u8]> {
        Arc::clone(&self.trust_set)
    }

    /// The current trust version.
    #[must_use]
    pub const fn trust_version(&self) -> u64 {
        self.trust_version
    }

    /// The active `unlock-token` signing key ID listed in the trust set (#222),
    /// if an unlock key was loaded.
    #[must_use]
    pub const fn unlock_kid(&self) -> Option<Kid> {
        self.unlock_kid
    }

    /// Signs a break-glass unlock token with this authority's `unlock-token`
    /// key (#222).
    ///
    /// # Errors
    ///
    /// [`palisade_proto::pki::unlock::IssueError`] if claims or signing fail.
    pub fn sign_unlock_token(
        &self,
        claims: palisade_proto::pki::unlock::Claims,
    ) -> Result<palisade_proto::pki::unlock::UnlockToken, palisade_proto::pki::unlock::IssueError>
    {
        palisade_proto::pki::unlock::UnlockToken::sign(claims, &self.signer)
    }
}

fn read_single_cert(path: &Path, label: &str) -> Result<Vec<u8>, AuthorityError> {
    let certs =
        crate::tls::read_certs(path).map_err(|e| AuthorityError(format!("{label}: {e}")))?;
    if certs.len() != 1 {
        return Err(AuthorityError(format!(
            "{label} ({}) must contain exactly one PEM certificate, found {}",
            path.display(),
            certs.len()
        )));
    }
    Ok(certs[0].as_ref().to_vec())
}

fn read_pkcs8_pem(path: &Path) -> Result<Pkcs8, AuthorityError> {
    use base64::Engine as _;
    let secret = crate::secret::read_secret_file(path, MAX_KEY_FILE).map_err(AuthorityError)?;
    let text = std::str::from_utf8(secret.expose())
        .map_err(|_| AuthorityError(format!("{}: private key is not UTF-8 PEM", path.display())))?;
    let b64: zeroize::Zeroizing<String> = zeroize::Zeroizing::new(
        text.lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with("-----"))
            .collect::<String>(),
    );
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|_| {
            AuthorityError(format!(
                "{}: invalid PKCS#8 PEM private key encoding",
                path.display()
            ))
        })?;
    Ok(Pkcs8::new(der))
}

fn read_bounded_file(path: &Path, limit: u64) -> Result<Vec<u8>, AuthorityError> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)
        .map_err(|e| AuthorityError(format!("cannot read {}: {e}", path.display())))?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| AuthorityError(format!("cannot read {}: {e}", path.display())))?;
    if bytes.len() as u64 > limit {
        return Err(AuthorityError(format!(
            "{} is larger than {limit} bytes",
            path.display()
        )));
    }
    Ok(bytes)
}

/// Exposes [`leaf_key::generate_pkcs8`] for callers that only import this
/// module.
pub use leaf_key::generate_pkcs8;

fn fixed_policy(
    tenant: TenantId,
    group: Uuid7,
    quarantine: bool,
    version: u64,
    now: Timestamp,
) -> Result<palisade_policy::bundle::Compiled, AuthorityError> {
    let (name, mode) = if quarantine {
        ("Quarantine Lockdown", "enforce")
    } else {
        ("No policy", "audit")
    };
    let doc = serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": group.to_string(),
            "name": name,
            "revision": version,
            "mode": mode,
            "rule_sets": []
        },
        "rule_sets": []
    })
    .to_string();
    let doc = palisade_policy::model::PolicyDocument::from_json(&doc)
        .map_err(|e| AuthorityError(format!("built-in policy JSON: {e}")))?;
    let policy_id = doc.policy.id;
    let schema_version = doc.schema_version;
    let validated = doc
        .validate()
        .map_err(|e| AuthorityError(format!("built-in policy validation: {e:?}")))?;
    let mut header = palisade_policy::bundle::Header::new(
        palisade_policy::bundle::Target {
            tenant: tenant.0,
            scope: palisade_policy::bundle::TargetScope::Group(group),
        },
        version,
        now.unix_micros(),
    );
    header.schema_version = schema_version;
    let source = palisade_policy::bundle::Source {
        policy: &validated,
        catalogue: &palisade_policy::library::Catalogue::default(),
        from: palisade_policy::library::Visibility::Global,
        sources: palisade_policy::bundle::SourceRevisions {
            policies: vec![(policy_id, version)],
            libraries: Vec::new(),
        },
        facts: palisade_policy::analysis::Facts::default(),
        admin: None,
    };
    palisade_policy::bundle::compile(
        &source,
        header,
        &palisade_policy::bundle::BundleLimits::DEFAULT,
    )
    .map_err(|e| AuthorityError(format!("built-in policy compile: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::events::Uuid7;
    use palisade_proto::pki::{SkewTolerance, TrustAnchor};
    use std::str::FromStr;

    fn now() -> Timestamp {
        Timestamp::from_str("2026-11-29T00:00:00.000000Z").unwrap()
    }

    #[test]
    fn the_development_hierarchy_issues_device_certificates_and_a_valid_trust_set() {
        let dev = Authority::generate(now(), &[DnsName::from_str("localhost").unwrap()]).unwrap();
        let a = &dev.authority;
        assert_eq!(dev.server_chain.len(), 3);
        assert!(a.sign_policy(b"not a bundle").is_err());
        assert_eq!(a.trust_version(), 1);
        // An agent pinned to the root accepts the trust set.
        let mut anchor = TrustAnchor::new(a.root_key().clone(), SkewTolerance::DEFAULT).unwrap();
        let set = anchor.accept(&a.trust_set(), now()).unwrap();
        assert!(set.pins(a.root_key().spki_der()));
        assert_eq!(set.policy_keys().count(), 1);
        assert_eq!(set.unlock_keys().count(), 1);

        let (key, _) = LeafKey::generate().unwrap();
        let device = HostId(Uuid7::from_str("019a0000-0000-7000-8000-000000000001").unwrap());
        let tenant = TenantId(Uuid7::from_str("019a0000-0000-7000-8000-0000000000aa").unwrap());
        let cert = a
            .issue_device(key.public_key(), device, tenant, now(), 30)
            .unwrap();
        assert_eq!(
            cert.validity().not_after().unix_micros() - cert.validity().not_before().unix_micros(),
            30 * MICROS_PER_DAY
        );
        assert_eq!(
            a.issue_device(key.public_key(), device, tenant, now(), 91),
            Err(IssueError::LifetimeTooLong)
        );
        assert!(format!("{a:?}").starts_with("Authority"));
        assert_eq!(a.chain(), vec![a.issuing_der().to_vec()]);
        assert!(!a.root_der().is_empty());
    }
}
