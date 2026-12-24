//! `palisade-server init`: every key, certificate and secret of a new
//! installation, and a configuration that uses them.
//!
//! It keeps files that exist and makes the ones that are missing, so running
//! it again repairs a set, or replaces a file that was deleted on purpose,
//! such as an expiring `tls/server.crt`.

use std::io::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use palisade_proto::events::{DnsName, Timestamp};
use palisade_proto::pki::issue::{CaCertificate, LeafCertificate};
use palisade_proto::pki::leaf_key::{LeafKey, generate_pkcs8};
use palisade_proto::pki::{
    KeyPurpose, KeyStatus, Kid, PublicKey, SignatureAlgorithm, SignedTrustSet, Signer as _,
    SoftwareSigner, TrustSet, TrustedKey, Validity,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use zeroize::Zeroizing;

const P384: SignatureAlgorithm = SignatureAlgorithm::EcdsaP384Sha384;
const DAY_MICROS: i64 = 86_400 * 1_000_000;
const ROOT_DAYS: i64 = 3650;
/// The issuing CA, and the policy and unlock keys that agents trust.
const ISSUING_DAYS: i64 = 1825;
const SERVER_DAYS: i64 = 397;
const MAX_KEY_FILE: usize = 64 * 1024;

const ROOT_KEY: &str = "tls/root-ca.key";
const ROOT_CERT: &str = "tls/root-ca.crt";
const ISSUING_KEY: &str = "tls/agent-ca.key";
const ISSUING_CERT: &str = "tls/agent-ca.crt";
const SERVER_KEY: &str = "tls/server.key";
const SERVER_CERT: &str = "tls/server.crt";
const TRUST_SET: &str = "tls/trust-set.bin";
const POLICY_KEY: &str = "secrets/policy-signing.key";
const UNLOCK_KEY: &str = "secrets/unlock-signing.key";
const CONFIG: &str = "server.toml";
/// Random secrets of 32 bytes.
const RANDOM: &[&str] = &[
    "secrets/db-owner.password",
    "secrets/db-runtime.password",
    "secrets/enrol-pepper.key",
    "secrets/escrow-kek.key",
    "secrets/management-kek.key",
];

/// What to make.
#[derive(Debug, clap::Args)]
pub struct InitArgs {
    /// Where to write `server.toml`, `tls/` and `secrets/`.
    #[arg(long, value_name = "DIR")]
    pub out_dir: PathBuf,
    /// The name that browsers and enrolling agents use, such as `palisade.example.com`.
    #[arg(long, value_name = "NAME")]
    pub admin_host: String,
    /// The name that enrolled agents use. It can be the same name.
    #[arg(long, value_name = "NAME")]
    pub agent_host: String,
    /// Another DNS name for the server certificate, repeatable.
    #[arg(long = "extra-san", value_name = "NAME")]
    pub extra_san: Vec<String>,
    /// The address that both listeners bind.
    #[arg(long, default_value = "0.0.0.0", value_name = "ADDR")]
    pub bind: IpAddr,
    /// The database server. Anything but this machine must use TLS.
    #[arg(long, default_value = "127.0.0.1", value_name = "HOST")]
    pub database_host: String,
}

/// What [`run`] did.
#[derive(Debug)]
pub struct Made {
    /// Files written, relative to the directory.
    pub written: Vec<&'static str>,
    /// Files that were there and were kept.
    pub kept: Vec<&'static str>,
    /// The pin that agents check, `sha256/` and 64 hex digits.
    pub ca_pin: String,
}

struct Dir<'a> {
    root: &'a Path,
    made: Made,
}

impl Dir<'_> {
    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// Whether `name` must be made.
    fn missing(&mut self, name: &'static str) -> Result<bool, String> {
        let path = self.path(name);
        let there = path
            .try_exists()
            .map_err(|e| format!("cannot check {}: {e}", path.display()))?;
        if there {
            self.made.kept.push(name);
        }
        Ok(!there)
    }

    fn write(&mut self, name: &'static str, bytes: &[u8], secret: bool) -> Result<(), String> {
        let path = self.path(name);
        let file = if secret {
            crate::secret::create_secret_file(&path)
        } else {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
        };
        file.and_then(|mut f| {
            f.write_all(bytes)?;
            f.sync_all()
        })
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        self.made.written.push(name);
        Ok(())
    }

    /// Loads the P-384 key in `name`, made first if missing, into `signer`.
    /// A new key would not fit `listed_in`, if that is already there.
    fn key(
        &mut self,
        signer: &mut SoftwareSigner,
        name: &'static str,
        purpose: KeyPurpose,
        listed_in: &str,
    ) -> Result<PublicKey, String> {
        if self.missing(name)? {
            if self.path(listed_in).exists() {
                return Err(format!(
                    "{name} is missing, but agents trust the one that {listed_in} was made for; \
                     put it back from a backup"
                ));
            }
            let key = generate_pkcs8(P384).map_err(|e| format!("cannot make a key: {e}"))?;
            let pem = Zeroizing::new(pem("PRIVATE KEY", key.expose()));
            self.write(name, pem.as_bytes(), true)?;
        }
        let path = self.path(name);
        let raw = crate::secret::read_secret_file(&path, MAX_KEY_FILE)?;
        let key = PrivateKeyDer::from_pem_slice(raw.expose())
            .map_err(|e| format!("{} is not a PEM private key: {e}", path.display()))?;
        let kid = signer
            .import_pkcs8(purpose, P384, key.secret_der())
            .map_err(|e| format!("{} is not a P-384 PKCS#8 key: {e}", path.display()))?;
        signer
            .public_key(&kid)
            .ok_or_else(|| "a key vanished".to_owned())
    }

    fn ca(&self, name: &str, purpose: KeyPurpose) -> Result<CaCertificate, String> {
        let path = self.path(name);
        let der = CertificateDer::from_pem_file(&path)
            .map_err(|e| format!("cannot read the certificate {}: {e}", path.display()))?;
        CaCertificate::from_der(&der, purpose).map_err(|e| format!("{}: {e}", path.display()))
    }
}

fn pem(label: &str, der: &[u8]) -> String {
    let body = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(der));
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(64) {
        out.extend(line.iter().copied().map(char::from));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// From a day ago, for clocks that are behind, for `days`.
fn validity(now: Timestamp, days: i64) -> Result<Validity, String> {
    let at = |micros: i64| {
        Timestamp::from_unix_micros(now.unix_micros().saturating_add(micros))
            .ok_or_else(|| "the clock is out of range".to_owned())
    };
    Validity::new(at(-DAY_MICROS)?, at(days * DAY_MICROS)?).map_err(|e| e.to_string())
}

fn dns(name: &str) -> Result<DnsName, String> {
    let name = name.strip_prefix("DNS:").unwrap_or(name);
    if name.parse::<IpAddr>().is_ok() || name.starts_with("IP:") {
        return Err(format!(
            "`{name}` is an address; agents and browsers need a DNS name for the server"
        ));
    }
    DnsName::normalise(name).map_err(|e| format!("`{name}` is not a DNS name: {e}"))
}

/// Makes what is missing in `args.out_dir`.
///
/// # Errors
///
/// A message that says what is wrong with an argument or a file.
pub fn run(args: &InitArgs, now: Timestamp) -> Result<Made, String> {
    let admin = dns(&args.admin_host)?;
    let agent = dns(&args.agent_host)?;
    let mut names = vec![admin.clone()];
    for name in std::iter::once(Ok(agent.clone())).chain(args.extra_san.iter().map(|n| dns(n))) {
        let name = name?;
        if !names.contains(&name) {
            names.push(name);
        }
    }

    if args.database_host.parse::<IpAddr>().is_err() {
        dns(&args.database_host)?;
    }

    for sub in ["tls", "secrets"] {
        let dir = args.out_dir.join(sub);
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    #[cfg(unix)]
    for dir in [args.out_dir.join("tls"), args.out_dir.join("secrets")] {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot restrict {}: {e}", dir.display()))?;
    }
    let mut dir = Dir {
        root: &args.out_dir,
        made: Made {
            written: Vec::new(),
            kept: Vec::new(),
            ca_pin: String::new(),
        },
    };
    let mut signer = SoftwareSigner::new();

    // The root key is needed only to sign the issuing CA and the trust set,
    // so that it can be kept somewhere else afterwards.
    let exists = |name: &str| args.out_dir.join(name).exists();
    let need_root = ![ROOT_CERT, ISSUING_CERT, TRUST_SET]
        .iter()
        .all(|n| exists(n));
    if need_root {
        if exists(ROOT_CERT) && !exists(ROOT_KEY) {
            return Err(format!(
                "{ROOT_KEY} is needed to make what is missing; put it back while this runs"
            ));
        }
        let public = dir.key(&mut signer, ROOT_KEY, KeyPurpose::RootCa, ROOT_CERT)?;
        if dir.missing(ROOT_CERT)? {
            let kid = Kid::of_spki(public.spki_der());
            let cert = CaCertificate::self_signed_root(
                &signer,
                &kid,
                "Palisade Root CA",
                validity(now, ROOT_DAYS)?,
            )
            .map_err(|e| format!("cannot make the root certificate: {e}"))?;
            dir.write(ROOT_CERT, pem("CERTIFICATE", cert.der()).as_bytes(), false)?;
        }
    } else {
        dir.made.kept.push(ROOT_CERT);
    }
    let root = dir.ca(ROOT_CERT, KeyPurpose::RootCa)?;

    let issuing_key = dir.key(
        &mut signer,
        ISSUING_KEY,
        KeyPurpose::IssuingCa,
        ISSUING_CERT,
    )?;
    if dir.missing(ISSUING_CERT)? {
        let cert = CaCertificate::issuing_ca(
            &signer,
            &root,
            &issuing_key,
            "Palisade Issuing CA",
            validity(now, ISSUING_DAYS)?,
        )
        .map_err(|e| format!("cannot make the issuing certificate: {e}"))?;
        dir.write(
            ISSUING_CERT,
            pem("CERTIFICATE", cert.der()).as_bytes(),
            false,
        )?;
    }
    let issuing = dir.ca(ISSUING_CERT, KeyPurpose::IssuingCa)?;

    // A certificate without its key is of no use, and the reverse.
    if !exists(SERVER_CERT) || !exists(SERVER_KEY) {
        for name in [SERVER_CERT, SERVER_KEY] {
            if exists(name) {
                return Err(format!(
                    "only {name} is there; delete it to make both the certificate and its key"
                ));
            }
        }
        let (key, pkcs8) = LeafKey::generate().map_err(|e| format!("cannot make a key: {e}"))?;
        // The issuing CA cannot vouch for longer than it is valid itself.
        let wanted = validity(now, SERVER_DAYS)?;
        let valid = Validity::new(
            wanted.not_before(),
            wanted.not_after().min(issuing.validity().not_after()),
        )
        .map_err(|_| format!("{ISSUING_CERT} has expired; make a new installation's keys"))?;
        let cert = LeafCertificate::server(&signer, &issuing, key.public_key(), &names, valid)
            .map_err(|e| format!("cannot make the server certificate: {e}"))?;
        // Agents find the pinned root in the chain the server sends.
        let chain = [cert.der(), issuing.der(), root.der()]
            .map(|der| pem("CERTIFICATE", der))
            .concat();
        let key = Zeroizing::new(pem("PRIVATE KEY", pkcs8.expose()));
        dir.write(SERVER_KEY, key.as_bytes(), true)?;
        dir.write(SERVER_CERT, chain.as_bytes(), false)?;
    } else {
        dir.made.kept.extend([SERVER_CERT, SERVER_KEY]);
    }

    let policy = dir.key(
        &mut signer,
        POLICY_KEY,
        KeyPurpose::PolicySigning,
        TRUST_SET,
    )?;
    let unlock = dir.key(&mut signer, UNLOCK_KEY, KeyPurpose::UnlockToken, TRUST_SET)?;
    if dir.missing(TRUST_SET)? {
        let set = trust_set(&root, policy, unlock, now)?;
        let signed = SignedTrustSet::sign(&set, &signer, &[root.kid()])
            .map_err(|e| format!("cannot sign the trust set: {e}"))?;
        dir.write(TRUST_SET, &signed.encode(), false)?;
    }

    for name in RANDOM {
        if dir.missing(name)? {
            let mut bytes = Zeroizing::new([0_u8; 32]);
            crate::tls::fill_random(&mut *bytes).map_err(|e| format!("no randomness: {e:?}"))?;
            let text =
                Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(bytes.as_slice()));
            dir.write(name, text.as_bytes(), true)?;
        }
    }
    if dir.missing(CONFIG)? {
        let text = config(args, &admin, &agent);
        dir.write(CONFIG, text.as_bytes(), false)?;
    }
    dir.made.ca_pin = format!("sha256/{}", root.public_key().spki_sha256());
    Ok(dir.made)
}

fn trust_set(
    root: &CaCertificate,
    policy: PublicKey,
    unlock: PublicKey,
    now: Timestamp,
) -> Result<TrustSet, String> {
    let fail = |e: &dyn std::fmt::Display| format!("cannot make the trust set: {e}");
    let mut set = TrustSet::new(1, now, &[P384]).map_err(|e| fail(&e))?;
    let trusted = |key, purpose, validity| {
        TrustedKey::new(key, purpose, P384, KeyStatus::Active, validity).map_err(|e| fail(&e))
    };
    set.add_trust_key(trusted(
        root.public_key().clone(),
        KeyPurpose::RootCa,
        root.validity(),
    )?)
    .map_err(|e| fail(&e))?;
    set.add_server_pin(root.public_key().spki_sha256())
        .map_err(|e| fail(&e))?;
    let years = validity(now, ISSUING_DAYS)?;
    set.add_policy_key(trusted(policy, KeyPurpose::PolicySigning, years)?)
        .map_err(|e| fail(&e))?;
    set.add_unlock_key(trusted(unlock, KeyPurpose::UnlockToken, years)?)
        .map_err(|e| fail(&e))?;
    Ok(set)
}

fn config(args: &InitArgs, admin: &DnsName, agent: &DnsName) -> String {
    let local = args.database_host == "localhost"
        || args
            .database_host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    // Nothing leaves the machine, and a new PostgreSQL has no certificate.
    let database_tls = if local { "disable" } else { "verify-full" };
    let host = &args.database_host;
    format!(
        r#"# Written by `palisade-server init`. Every setting: crates/palisade-server/README.md

[tls]
cert_file = "{SERVER_CERT}"
key_file = "{SERVER_KEY}"

# The console, the management API, and enrolment.
[listen.admin]
bind = "{bind}"
port = 8443
public_url = "https://{admin}:8443"

# Enrolled agents, which show a client certificate.
[listen.agent]
bind = "{bind}"
port = 8444
public_url = "https://{agent}:8444"
client_ca_file = "{ISSUING_CERT}"

[listen.metrics]
bind = "127.0.0.1"
port = 9464

[management]
# Encrypts the secrets in the database. The server does not start without it: back it up.
kek_file = "secrets/management-kek.key"

[enrol]
root_cert_file = "{ROOT_CERT}"
issuing_cert_file = "{ISSUING_CERT}"
issuing_key_file = "{ISSUING_KEY}"
trust_set_file = "{TRUST_SET}"
pepper_file = "secrets/enrol-pepper.key"
policy_key_file = "{POLICY_KEY}"
unlock_key_file = "{UNLOCK_KEY}"
escrow_kek_file = "secrets/escrow-kek.key"

[database]
host = "{host}"
port = 5432
name = "palisade"
user = "palisade_app"
password_file = "secrets/db-runtime.password"
tls = "{database_tls}"

[database.migration]
user = "palisade_owner"
password_file = "secrets/db-owner.password"

[clock]
ntp_servers = ["pool.ntp.org"]
"#,
        bind = args.bind,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::pki::{Clock as _, SystemClock};

    fn args(dir: &Path) -> InitArgs {
        InitArgs {
            out_dir: dir.to_owned(),
            admin_host: "console.example.test".into(),
            agent_host: "Agents.example.test".into(),
            extra_san: vec!["DNS:other.example.test".into()],
            bind: "0.0.0.0".parse().unwrap(),
            database_host: "127.0.0.1".into(),
        }
    }

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("palisade-init-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn restore(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn what_it_writes_passes_the_servers_own_checks() {
        let dir = temp("checks");
        let now = SystemClock.now();
        let made = run(&args(&dir), now).unwrap();
        assert!(made.kept.is_empty(), "{:?}", made.kept);
        let loaded = crate::config::load(&dir.join(CONFIG), &[]).unwrap();
        let enrol = loaded.config.enrol.as_ref().unwrap();
        let problems = crate::enrol::production::preflight(enrol, now);
        assert!(problems.is_empty(), "{problems:?}");
        crate::server::prepare(&loaded.config, &[]).unwrap();
        let service = crate::enrol::production::ProductionEnrol::load(
            enrol,
            std::sync::Arc::new(SystemClock),
            None,
        )
        .unwrap();
        assert!(service.authority.can_sign_policy());
        let pin = service.authority.root_key().spki_sha256();
        assert_eq!(made.ca_pin, format!("sha256/{pin}"));

        // Again: nothing changes, also without the root key.
        let before = std::fs::read(dir.join(TRUST_SET)).unwrap();
        std::fs::remove_file(dir.join(ROOT_KEY)).unwrap();
        let again = run(&args(&dir), now).unwrap();
        assert!(again.written.is_empty(), "{:?}", again.written);
        assert_eq!(again.ca_pin, made.ca_pin);
        assert_eq!(std::fs::read(dir.join(TRUST_SET)).unwrap(), before);

        // A server certificate is replaced by deleting it.
        std::fs::remove_file(dir.join(SERVER_CERT)).unwrap();
        assert!(run(&args(&dir), now).unwrap_err().contains(SERVER_KEY));
        std::fs::remove_file(dir.join(SERVER_KEY)).unwrap();
        assert_eq!(
            run(&args(&dir), now).unwrap().written,
            [SERVER_KEY, SERVER_CERT]
        );
        // Late in the issuing CA's life, the certificate is valid for less.
        for name in [SERVER_CERT, SERVER_KEY] {
            std::fs::remove_file(dir.join(name)).unwrap();
        }
        let late = now.unix_micros() + (ISSUING_DAYS - 30) * DAY_MICROS;
        run(&args(&dir), Timestamp::from_unix_micros(late).unwrap()).unwrap();

        // Agents trust the keys in the trust set; others would not do.
        for (key, listed_in) in [
            (POLICY_KEY, TRUST_SET),
            (UNLOCK_KEY, TRUST_SET),
            (ISSUING_KEY, ISSUING_CERT),
        ] {
            let kept = std::fs::read(dir.join(key)).unwrap();
            std::fs::remove_file(dir.join(key)).unwrap();
            let refused = run(&args(&dir), now).unwrap_err();
            assert!(refused.contains(key) && refused.contains(listed_in));
            assert!(!dir.join(key).exists());
            restore(&dir.join(key), &kept);
        }

        // What the root signs needs its key.
        std::fs::remove_file(dir.join(TRUST_SET)).unwrap();
        assert!(run(&args(&dir), now).unwrap_err().contains(ROOT_KEY));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_address_is_refused_before_anything_is_written() {
        let dir = temp("address");
        for bad in ["10.0.0.1", "IP:10.0.0.1", "not a name"] {
            let mut a = args(&dir);
            a.admin_host = bad.into();
            run(&a, SystemClock.now()).unwrap_err();
        }
        assert!(!dir.exists());
    }

    #[test]
    fn a_remote_database_must_prove_who_it_is() {
        let mut a = args(Path::new("x"));
        a.database_host = "db.example.test".into();
        let name = dns("a.example.test").unwrap();
        assert!(config(&a, &name, &name).contains("tls = \"verify-full\""));
    }
}
