//! Credential lures: decoy local administrator accounts and decoy browser
//! credentials whose use exposes an attacker (#181).
//!
//! [`LureManager::reconcile`] brings a host in line with the policy's
//! `CredentialLures` settings through a [`LureBackend`]: the Windows
//! account and user-rights APIs in production, [`InMemoryLureBackend`] in
//! tests and on other platforms.
//!
//! No real credential is ever stored. Each lure password is 40 random
//! characters, generated from the OS random source, handed to the backend in
//! a [`LockedSecret`] and dropped. Only a salted SHA-256 verifier leaves the
//! agent (for the server, which keeps it to recognise a replayed lure); the
//! agent's persisted [`LureRecord`]s hold names and dates only. Lure accounts
//! are denied every logon right, so a guessed or harvested password still
//! cannot log on, and any attempt raises `credential.lure.used`.
//!
//! Decoy browser credentials are planted as a decoy credential file rather
//! than written into a browser's own store (the issue's default): browsers
//! encrypt their stores with per-user keys and offer no supported import
//! path that is safe to automate, and modifying a user's real store risks
//! the user's own data. The decoy names an admin portal on an unused
//! internal hostname; resolving or connecting to it is the tripwire (#176).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io;

use palisade_policy::credential::{BUILTIN_LURE_NAMES, CredentialLures, LureNames};
use palisade_proto::events::{LogonType, Timestamp};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::tamper::memory::LockedSecret;

/// Characters in a lure password (the issue asks for 32 or more).
pub const LURE_PASSWORD_LEN: usize = 40;
const _: () = assert!(LURE_PASSWORD_LEN >= 32);
/// The user rights a lure account is denied.
pub const DENIED_LOGON_RIGHTS: &[&str] = &[
    "SeDenyInteractiveLogonRight",
    "SeDenyNetworkLogonRight",
    "SeDenyRemoteInteractiveLogonRight",
    "SeDenyBatchLogonRight",
    "SeDenyServiceLogonRight",
];
/// Description given to lure accounts. Plausible, and the same on every
/// host, so it does not single the account out.
pub const LURE_ACCOUNT_DESCRIPTION: &str = "Legacy maintenance account";
/// The internal domain decoy hostnames are created under. `.internal` is
/// reserved for private use, so it never resolves on the internet.
pub const LURE_DOMAIN: &str = "corp.internal";
const MICROS_PER_DAY: i64 = 86_400_000_000;
const PASSWORD_ALPHABET: &[u8] =
    b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#$%&*+-=?@^_~";

/// The kind of lure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LureKind {
    /// A decoy local administrator account.
    LocalAdmin,
    /// A decoy saved browser credential.
    Browser,
}

/// A deployed lure, as the agent persists it. Holds no secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LureRecord {
    /// Stable ID, `lure-<kind>-<n>`.
    pub id: String,
    /// The kind.
    pub kind: LureKind,
    /// The account name (the decoy username for a browser lure).
    pub account: String,
    /// The decoy hostname, for a browser lure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Where the decoy file was planted, for a browser lure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planted_at: Option<String>,
    /// When the password was last set, in Unix microseconds.
    pub rotated_at: i64,
}

/// What the server keeps for a lure: a salted hash of its password.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LureVerifier {
    /// The lure.
    pub lure_id: String,
    /// The account.
    pub account: String,
    /// 16 random bytes, lowercase hex.
    pub salt: String,
    /// SHA-256 of the salt bytes followed by the password, lowercase hex.
    pub sha256: String,
}

/// A decoy browser credential to plant.
pub struct BrowserLure<'a> {
    /// The lure.
    pub lure_id: &'a str,
    /// The decoy portal URL.
    pub url: &'a str,
    /// The decoy username.
    pub username: &'a str,
    /// The decoy password.
    pub password: &'a LockedSecret,
}

/// The OS operations lures need. Every call is idempotent.
pub trait LureBackend {
    /// The names of every local account.
    fn local_accounts(&self) -> io::Result<Vec<String>>;
    /// Creates a local account with `password` and `description`.
    fn create_account(
        &mut self,
        name: &str,
        password: &LockedSecret,
        description: &str,
    ) -> io::Result<()>;
    /// Sets an account's password.
    fn set_password(&mut self, name: &str, password: &LockedSecret) -> io::Result<()>;
    /// Adds an account to the local Administrators group.
    fn add_to_administrators(&mut self, name: &str) -> io::Result<()>;
    /// Assigns user rights (here: the deny-logon rights) to an account.
    fn assign_rights(&mut self, name: &str, rights: &[&str]) -> io::Result<()>;
    /// Deletes an account and its rights.
    fn delete_account(&mut self, name: &str) -> io::Result<()>;
    /// Plants a decoy credential file; returns where.
    fn plant_browser_lure(&mut self, lure: &BrowserLure<'_>) -> io::Result<String>;
    /// Removes a planted decoy file.
    fn remove_browser_lure(&mut self, planted_at: &str) -> io::Result<()>;
}

/// What a reconcile changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    /// Lures created.
    pub created: Vec<String>,
    /// Lures whose password was rotated.
    pub rotated: Vec<String>,
    /// Lures removed.
    pub removed: Vec<String>,
    /// Verifiers for every new or rotated password, for the server.
    pub verifiers: Vec<LureVerifier>,
}

/// The lure state of one host.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LureManager {
    /// Deployed lures.
    pub records: Vec<LureRecord>,
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// A random lure password from `random`: [`LURE_PASSWORD_LEN`] characters
/// with an upper-case letter, a lower-case letter, a digit and a symbol.
pub fn generate_password(
    random: &mut dyn FnMut(&mut [u8]) -> io::Result<()>,
) -> io::Result<LockedSecret> {
    // 256 is not a multiple of the alphabet size: reject the biased tail.
    let limit = 256 - 256 % PASSWORD_ALPHABET.len();
    for _ in 0..64 {
        let mut out = Vec::with_capacity(LURE_PASSWORD_LEN);
        while out.len() < LURE_PASSWORD_LEN {
            let mut buf = [0u8; 64];
            random(&mut buf)?;
            for b in buf {
                if usize::from(b) < limit && out.len() < LURE_PASSWORD_LEN {
                    out.push(PASSWORD_ALPHABET[usize::from(b) % PASSWORD_ALPHABET.len()]);
                }
            }
        }
        let classes = [
            out.iter().any(u8::is_ascii_uppercase),
            out.iter().any(u8::is_ascii_lowercase),
            out.iter().any(u8::is_ascii_digit),
            out.iter().any(|b| !b.is_ascii_alphanumeric()),
        ];
        if classes.iter().all(|c| *c) {
            return Ok(LockedSecret::new(out));
        }
        zeroize::Zeroize::zeroize(&mut out);
    }
    Err(io::Error::other(
        "the random source gave no usable lure password",
    ))
}

/// The verifier for `password`, salted with fresh bytes from `random`.
pub fn verifier(
    lure_id: &str,
    account: &str,
    password: &LockedSecret,
    random: &mut dyn FnMut(&mut [u8]) -> io::Result<()>,
) -> io::Result<LureVerifier> {
    let mut salt = [0u8; 16];
    random(&mut salt)?;
    let mut h = Sha256::new();
    h.update(salt);
    h.update(password.expose());
    Ok(LureVerifier {
        lure_id: lure_id.to_owned(),
        account: account.to_owned(),
        salt: hex(&salt),
        sha256: hex(&h.finalize()),
    })
}

/// Whether `password` matches `v` (server side, or in tests).
#[must_use]
pub fn verify(v: &LureVerifier, password: &[u8]) -> bool {
    let salt: Option<Vec<u8>> = (0..v.salt.len())
        .step_by(2)
        .map(|i| {
            v.salt
                .get(i..i + 2)
                .and_then(|p| u8::from_str_radix(p, 16).ok())
        })
        .collect();
    let Some(salt) = salt else { return false };
    let mut h = Sha256::new();
    h.update(&salt);
    h.update(password);
    let got = hex(&h.finalize());
    // Constant-time comparison of the hex digests.
    got.len() == v.sha256.len()
        && got
            .bytes()
            .zip(v.sha256.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

impl LureManager {
    /// The names of deployed lure accounts, for excluding them from
    /// privileged-account reports and labelling them in the console.
    #[must_use]
    pub fn lure_accounts(&self) -> BTreeSet<String> {
        self.records
            .iter()
            .filter(|r| r.kind == LureKind::LocalAdmin)
            .map(|r| r.account.to_ascii_lowercase())
            .collect()
    }

    /// `accounts` without lure accounts.
    #[must_use]
    pub fn without_lures(&self, accounts: &[String]) -> Vec<String> {
        let lures = self.lure_accounts();
        accounts
            .iter()
            .filter(|a| {
                let bare = a.rsplit('\\').next().unwrap_or(a).to_ascii_lowercase();
                !lures.contains(&bare)
            })
            .cloned()
            .collect()
    }

    /// Brings the host in line with `config`.
    ///
    /// `host_seed` spreads name choices across hosts (the host ID is a good
    /// seed), so lure names differ from host to host. Errors from the
    /// backend stop the reconcile; what was done before the error is kept
    /// in [`Self::records`], so the next reconcile resumes.
    pub fn reconcile(
        &mut self,
        config: &CredentialLures,
        host_groups: &[String],
        host_seed: &str,
        now: Timestamp,
        backend: &mut dyn LureBackend,
        random: &mut dyn FnMut(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<ReconcileReport> {
        let mut report = ReconcileReport::default();
        let deploy = config.enabled && !config.monitor_only(host_groups);
        let want_admins = if deploy {
            usize::from(
                config
                    .local_admin_lures
                    .min(palisade_policy::credential::config::MAX_LOCAL_ADMIN_LURES),
            )
        } else {
            0
        };
        let want_browser = deploy && config.browser_lures;

        // Remove what is no longer wanted.
        let mut admins_kept = 0usize;
        let mut browser_kept = false;
        let mut keep = Vec::with_capacity(self.records.len());
        let mut pending = std::mem::take(&mut self.records).into_iter();
        while let Some(r) = pending.next() {
            let wanted = match r.kind {
                LureKind::LocalAdmin => {
                    admins_kept += 1;
                    admins_kept <= want_admins
                }
                LureKind::Browser => {
                    let w = want_browser && !browser_kept;
                    browser_kept |= w;
                    w
                }
            };
            if wanted {
                keep.push(r);
                continue;
            }
            let removed = match r.kind {
                LureKind::LocalAdmin => backend.delete_account(&r.account),
                LureKind::Browser => r
                    .planted_at
                    .as_deref()
                    .map_or(Ok(()), |p| backend.remove_browser_lure(p)),
            };
            if let Err(e) = removed {
                // Keep this record and every one not yet looked at, so the
                // next reconcile retries.
                keep.push(r);
                keep.extend(pending);
                self.records = keep;
                return Err(e);
            }
            report.removed.push(r.id);
        }
        self.records = keep;

        // Rotate passwords that are due.
        let period = i64::from(config.rotation_days.max(1)).saturating_mul(MICROS_PER_DAY);
        for r in &mut self.records {
            if now.unix_micros().saturating_sub(r.rotated_at) < period {
                continue;
            }
            let password = generate_password(random)?;
            match r.kind {
                LureKind::LocalAdmin => backend.set_password(&r.account, &password)?,
                LureKind::Browser => {
                    if let Some(old) = r.planted_at.take() {
                        backend.remove_browser_lure(&old)?;
                    }
                    let url = format!(
                        "https://{}/login",
                        r.hostname.as_deref().unwrap_or(LURE_DOMAIN)
                    );
                    r.planted_at = Some(backend.plant_browser_lure(&BrowserLure {
                        lure_id: &r.id,
                        url: &url,
                        username: &r.account,
                        password: &password,
                    })?);
                }
            }
            report
                .verifiers
                .push(verifier(&r.id, &r.account, &password, random)?);
            r.rotated_at = now.unix_micros();
            report.rotated.push(r.id.clone());
        }

        // Create what is missing.
        let existing: BTreeSet<String> = backend
            .local_accounts()?
            .into_iter()
            .map(|a| a.to_ascii_lowercase())
            .collect();
        let pool: Vec<String> = match &config.lure_names {
            LureNames::Auto => BUILTIN_LURE_NAMES.iter().map(|s| (*s).to_owned()).collect(),
            LureNames::List(names) => names.clone(),
        };
        let start = seed_index(host_seed, pool.len());
        let mut candidates = pool
            .iter()
            .cycle()
            .skip(start)
            .take(pool.len())
            .filter(|n| palisade_policy::credential::valid_account_name(n));
        while self.count(LureKind::LocalAdmin) < want_admins {
            let taken = self.lure_accounts();
            let Some(name) = candidates
                .by_ref()
                .find(|n| {
                    let l = n.to_ascii_lowercase();
                    !existing.contains(&l) && !taken.contains(&l)
                })
                .cloned()
            else {
                // Every pool name is in use on this host: deploy fewer.
                break;
            };
            let id = self.next_id(LureKind::LocalAdmin);
            let password = generate_password(random)?;
            backend.create_account(&name, &password, LURE_ACCOUNT_DESCRIPTION)?;
            // From here the account exists: record it first, so a later
            // failure leaves it to be cleaned up on the next reconcile.
            self.records.push(LureRecord {
                id: id.clone(),
                kind: LureKind::LocalAdmin,
                account: name.clone(),
                hostname: None,
                planted_at: None,
                rotated_at: now.unix_micros(),
            });
            backend.assign_rights(&name, DENIED_LOGON_RIGHTS)?;
            backend.add_to_administrators(&name)?;
            report
                .verifiers
                .push(verifier(&id, &name, &password, random)?);
            report.created.push(id);
        }
        if want_browser && self.count(LureKind::Browser) == 0 {
            let id = self.next_id(LureKind::Browser);
            let mut tag = [0u8; 3];
            random(&mut tag)?;
            let hostname = format!("itadmin-{}.{LURE_DOMAIN}", hex(&tag));
            let username = pool
                .get(seed_index(&format!("{host_seed}/browser"), pool.len()))
                .cloned()
                .unwrap_or_else(|| "admin".to_owned());
            let password = generate_password(random)?;
            let url = format!("https://{hostname}/login");
            let planted_at = backend.plant_browser_lure(&BrowserLure {
                lure_id: &id,
                url: &url,
                username: &username,
                password: &password,
            })?;
            report
                .verifiers
                .push(verifier(&id, &username, &password, random)?);
            self.records.push(LureRecord {
                id: id.clone(),
                kind: LureKind::Browser,
                account: username,
                hostname: Some(hostname),
                planted_at: Some(planted_at),
                rotated_at: now.unix_micros(),
            });
            report.created.push(id);
        }
        Ok(report)
    }

    fn count(&self, kind: LureKind) -> usize {
        self.records.iter().filter(|r| r.kind == kind).count()
    }

    fn next_id(&self, kind: LureKind) -> String {
        let prefix = match kind {
            LureKind::LocalAdmin => "lure-admin-",
            LureKind::Browser => "lure-browser-",
        };
        let n = (1..)
            .find(|n| !self.records.iter().any(|r| r.id == format!("{prefix}{n}")))
            .unwrap_or(1);
        format!("{prefix}{n}")
    }
}

fn seed_index(seed: &str, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let d = Sha256::digest(seed.as_bytes());
    let mut n = [0u8; 8];
    n.copy_from_slice(d.get(..8).unwrap_or(&[0; 8]));
    usize::try_from(u64::from_le_bytes(n) % u64::try_from(len).unwrap_or(1)).unwrap_or(0)
}

/// Where a lure use was seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LureSource {
    /// A Security log logon event on this host or a domain controller.
    SecurityLog(u32),
    /// A DNS query or connection to a decoy hostname.
    Network,
}

impl LureSource {
    /// A short label for the event.
    #[must_use]
    pub fn as_str(self) -> String {
        match self {
            Self::SecurityLog(id) => format!("security_{id}"),
            Self::Network => "network".to_owned(),
        }
    }
}

/// A use of a lure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LureUse {
    /// The lure.
    pub lure_id: String,
    /// The kind.
    pub kind: LureKind,
    /// The account named.
    pub account: String,
    /// The account's domain, as the log gave it.
    pub domain: Option<String>,
    /// Where it was seen.
    pub source: String,
    /// Whether the logon succeeded (it never should).
    pub succeeded: bool,
    /// The logon type.
    pub logon_type: Option<LogonType>,
    /// The source IP address.
    pub source_ip: Option<String>,
    /// The source workstation.
    pub workstation: Option<String>,
    /// The local process that made the attempt, if any.
    pub process_id: Option<u32>,
    /// Its image.
    pub process_image: Option<String>,
    /// The decoy hostname, for a browser lure.
    pub hostname: Option<String>,
}

/// The fields of a Security log logon event the detector reads (4624,
/// 4625, 4648, 4768, 4769, 4776).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecurityLogon {
    /// The event ID.
    pub event_id: u32,
    /// `TargetUserName` (4648: the explicit credential's user).
    pub target_user: String,
    /// `TargetDomainName`.
    pub target_domain: Option<String>,
    /// `LogonType`.
    pub logon_type: Option<u32>,
    /// `IpAddress`.
    pub ip_address: Option<String>,
    /// `WorkstationName` / `Workstation`.
    pub workstation: Option<String>,
    /// `ProcessId`.
    pub process_id: Option<u32>,
    /// `ProcessName`.
    pub process_name: Option<String>,
}

/// The Security log events that can show a lure being used.
pub const LURE_SECURITY_EVENTS: &[u32] = &[4624, 4625, 4648, 4768, 4769, 4776];

fn logon_type(n: u32) -> Option<LogonType> {
    Some(match n {
        2 => LogonType::Interactive,
        3 => LogonType::Network,
        4 => LogonType::Batch,
        5 => LogonType::Service,
        7 => LogonType::Unlock,
        8 => LogonType::NetworkCleartext,
        9 => LogonType::NewCredentials,
        10 => LogonType::RemoteInteractive,
        11 => LogonType::CachedInteractive,
        12 => LogonType::CachedRemoteInteractive,
        13 => LogonType::CachedUnlock,
        _ => return None,
    })
}

fn bare_account(name: &str) -> String {
    let name = name.rsplit('\\').next().unwrap_or(name);
    let name = name.split('@').next().unwrap_or(name);
    name.trim().to_ascii_lowercase()
}

/// Recognises lure use. On a monitor-only host (a domain controller) it is
/// loaded with the lure names deployed anywhere in the tenant.
#[derive(Clone, Debug, Default)]
pub struct LureDetector {
    accounts: Vec<(String, String, LureKind)>,
    hostnames: Vec<(String, String)>,
}

impl LureDetector {
    /// A detector for `records`.
    #[must_use]
    pub fn new(records: &[LureRecord]) -> Self {
        let mut d = Self::default();
        for r in records {
            d.accounts
                .push((r.account.to_ascii_lowercase(), r.id.clone(), r.kind));
            if let Some(h) = &r.hostname {
                d.hostnames.push((h.to_ascii_lowercase(), r.id.clone()));
            }
        }
        d
    }

    /// Whether the detector watches anything.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty() && self.hostnames.is_empty()
    }

    /// Checks a Security log event.
    #[must_use]
    pub fn observe_logon(&self, e: &SecurityLogon) -> Option<LureUse> {
        if !LURE_SECURITY_EVENTS.contains(&e.event_id) {
            return None;
        }
        let who = bare_account(&e.target_user);
        let (account, id, kind) = self.accounts.iter().find(|(a, _, _)| *a == who)?;
        // A dash means "none" in the Security log.
        let some = |v: &Option<String>| {
            v.as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "-")
                .map(str::to_owned)
        };
        let ip = some(&e.ip_address).filter(|ip| ip != "::1" && ip != "127.0.0.1");
        let process_id = e.process_id.filter(|p| *p > 4);
        Some(LureUse {
            lure_id: id.clone(),
            kind: *kind,
            account: account.clone(),
            domain: some(&e.target_domain),
            source: LureSource::SecurityLog(e.event_id).as_str(),
            succeeded: e.event_id == 4624,
            logon_type: e.logon_type.and_then(logon_type),
            source_ip: ip,
            workstation: some(&e.workstation),
            process_id,
            process_image: process_id.and(some(&e.process_name)),
            hostname: None,
        })
    }

    /// Checks a DNS query or connection to `hostname` by a local process.
    #[must_use]
    pub fn observe_network(
        &self,
        hostname: &str,
        process_id: Option<u32>,
        process_image: Option<&str>,
    ) -> Option<LureUse> {
        let host = hostname.trim_end_matches('.').to_ascii_lowercase();
        let (h, id) = self.hostnames.iter().find(|(h, _)| *h == host)?;
        Some(LureUse {
            lure_id: id.clone(),
            kind: LureKind::Browser,
            account: String::new(),
            domain: None,
            source: LureSource::Network.as_str(),
            succeeded: false,
            logon_type: None,
            source_ip: None,
            workstation: None,
            process_id,
            process_image: process_image.map(str::to_owned),
            hostname: Some(h.clone()),
        })
    }
}

/// What to do about a lure use.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LureAction {
    /// End this local process.
    pub kill_pid: Option<u32>,
    /// Isolate the host (#177).
    pub isolate: bool,
}

/// The response the policy asks for.
#[must_use]
pub fn response_for(config: &CredentialLures, u: &LureUse) -> LureAction {
    LureAction {
        kill_pid: u.process_id.filter(|_| config.response.kill_process),
        isolate: config.response.isolate,
    }
}

/// An in-memory [`LureBackend`] for tests and non-Windows builds. It keeps
/// only names, group membership, rights and a password *hash*.
#[derive(Debug, Default)]
pub struct InMemoryLureBackend {
    /// Accounts, with the SHA-256 of their password.
    pub accounts: std::collections::BTreeMap<String, String>,
    /// Members of Administrators.
    pub administrators: BTreeSet<String>,
    /// Rights by account.
    pub rights: std::collections::BTreeMap<String, Vec<String>>,
    /// Planted decoy files and their content (the decoy password is fake).
    pub planted: std::collections::BTreeMap<String, String>,
    /// Make the next call of this name fail.
    pub fail_on: Option<&'static str>,
}

impl InMemoryLureBackend {
    fn check(&mut self, call: &'static str) -> io::Result<()> {
        if self.fail_on == Some(call) {
            self.fail_on = None;
            return Err(io::Error::other(format!("{call} failed")));
        }
        Ok(())
    }
}

impl LureBackend for InMemoryLureBackend {
    fn local_accounts(&self) -> io::Result<Vec<String>> {
        Ok(self.accounts.keys().cloned().collect())
    }

    fn create_account(
        &mut self,
        name: &str,
        password: &LockedSecret,
        _description: &str,
    ) -> io::Result<()> {
        self.check("create_account")?;
        self.accounts
            .insert(name.to_owned(), hex(&Sha256::digest(password.expose())));
        Ok(())
    }

    fn set_password(&mut self, name: &str, password: &LockedSecret) -> io::Result<()> {
        self.check("set_password")?;
        let slot = self
            .accounts
            .get_mut(name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such account"))?;
        *slot = hex(&Sha256::digest(password.expose()));
        Ok(())
    }

    fn add_to_administrators(&mut self, name: &str) -> io::Result<()> {
        self.check("add_to_administrators")?;
        self.administrators.insert(name.to_owned());
        Ok(())
    }

    fn assign_rights(&mut self, name: &str, rights: &[&str]) -> io::Result<()> {
        self.check("assign_rights")?;
        self.rights.insert(
            name.to_owned(),
            rights.iter().map(|r| (*r).to_owned()).collect(),
        );
        Ok(())
    }

    fn delete_account(&mut self, name: &str) -> io::Result<()> {
        self.check("delete_account")?;
        self.accounts.remove(name);
        self.administrators.remove(name);
        self.rights.remove(name);
        Ok(())
    }

    fn plant_browser_lure(&mut self, lure: &BrowserLure<'_>) -> io::Result<String> {
        self.check("plant_browser_lure")?;
        let path = format!(
            r"C:\Users\Public\Documents\{}\saved-logins.csv",
            lure.lure_id
        );
        let password = String::from_utf8_lossy(lure.password.expose()).into_owned();
        self.planted.insert(
            path.clone(),
            format!(
                "url,username,password\n{},{},{password}\n",
                lure.url, lure.username
            ),
        );
        Ok(path)
    }

    fn remove_browser_lure(&mut self, planted_at: &str) -> io::Result<()> {
        self.check("remove_browser_lure")?;
        self.planted.remove(planted_at);
        Ok(())
    }
}
