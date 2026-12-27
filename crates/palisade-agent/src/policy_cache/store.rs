//! The policy cache on disk (ADR 0007): the `active`, `previous` and
//! `pending` files under the agent's store directory, and the copies of the
//! anti-rollback record.
//!
//! Every write goes to a temporary file that is flushed to disk, then
//! renamed over its target. On Windows the rename is `MoveFileExW` with
//! `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`, so it is durable
//! before the call returns. Elsewhere it is `rename(2)` followed by a flush
//! of the directory. A power loss therefore leaves either the old file or
//! the new one, never a torn file.
//!
//! The directory must be SYSTEM-only (#220); the installer creates it. The
//! files are authenticated by their signatures, not by their permissions.
//! With a [`Sealer`] (#326) each cache file is sealed with AES-256-GCM
//! under a data key whose keyring is protected by machine-scope DPAPI; the
//! opened bytes are still the signed envelope, verified as before.

use std::{
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use std::sync::{Arc, Mutex, OnceLock};

use palisade_policy::bundle::format::DEFAULT_MAX_BYTES;
use palisade_proto::policy_bundle::{
    at_rest::{self, KeyRing},
    record::SEALED_LEN_WITH_FALLBACK,
    select::CacheFile,
};

use super::protect::{KEYRING_PURPOSE, Protector, RECORD_PURPOSE};

/// The largest cache file the agent reads: the 64 MiB bundle limit (#225)
/// plus 1 MiB for the envelope around it. A larger file is not read at all
/// and counts as unreadable.
pub const MAX_FILE_BYTES: u64 = DEFAULT_MAX_BYTES as u64 + (1 << 20);

/// The largest sealed keyring or protected record copy read: far above
/// what DPAPI makes of either.
const MAX_SECRET_BYTES: u64 = 16 * 1024;

// PLCE v1 holds the envelope framing and signature list in the clear next
// to its sealed payload, in one atomic file. PLCS is the older whole-file
// format. Both yield the original envelope for publisher verification.
const DETACHED_MAGIC: &[u8] = b"PLCE\x01";
const CACHE_LIMIT: u64 = MAX_FILE_BYTES + at_rest::OVERHEAD as u64 + 7;

fn looks_encrypted(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PLCE") || at_rest::looks_sealed(bytes)
}

fn seal_envelope(sealer: &Sealer, bytes: &[u8]) -> io::Result<Vec<u8>> {
    let Some(range) = super::verify::payload_range(bytes) else {
        return sealer.seal(bytes);
    };
    let tail = &bytes[range.end..];
    let max = palisade_proto::policy_bundle::envelope::MAX_OVERHEAD;
    if tail.is_empty() || tail.len() > max {
        return sealer.seal(bytes);
    }
    let tail_len = u16::try_from(tail.len()).map_err(io::Error::other)?;
    let mut out = DETACHED_MAGIC.to_vec();
    out.extend_from_slice(&tail_len.to_be_bytes());
    out.extend_from_slice(&bytes[..range.start]);
    out.extend_from_slice(tail);
    out.extend_from_slice(&sealer.seal(&bytes[range])?);
    Ok(out)
}

fn open_envelope(sealer: &Sealer, bytes: &[u8]) -> io::Result<Vec<u8>> {
    let Some(rest) = bytes.strip_prefix(DETACHED_MAGIC) else {
        return sealer.open_file(bytes);
    };
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid sealed policy framing");
    let (len, rest) = rest.split_first_chunk::<2>().ok_or_else(invalid)?;
    let len = usize::from(u16::from_be_bytes(*len));
    if len == 0 || len > palisade_proto::policy_bundle::envelope::MAX_OVERHEAD {
        return Err(invalid());
    }
    let (header, rest) = rest.split_first_chunk::<6>().ok_or_else(invalid)?;
    let (tail, ciphertext) = rest.split_at_checked(len).ok_or_else(invalid)?;
    let payload = sealer.open_file(ciphertext)?;
    let mut envelope = header.to_vec();
    envelope.extend_from_slice(&payload);
    envelope.extend_from_slice(tail);
    if super::verify::payload_range(&envelope) != Some(6..6 + payload.len()) {
        return Err(invalid());
    }
    Ok(envelope)
}

/// Lock shared by the administrative process and service. Closing the file
/// releases the lock, including if the owner abruptly stops.
pub(crate) fn exclusive(dir: &Path, name: &str) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(name))?;
    file.lock()?;
    Ok(file)
}

/// The `active`, `previous` and `pending` files in one directory.
#[derive(Debug, Clone)]
pub struct PolicyStore {
    pub(super) clone_policy: Option<crate::comms::identity::ClonePolicy>,
    dir: PathBuf,
    sealer: OnceLock<Arc<Sealer>>,
    enrolled_protector: Option<Arc<dyn Protector>>,
}

impl PolicyStore {
    /// The store in `dir`, which is created if it does not exist.
    ///
    /// # Errors
    ///
    /// The I/O error if the directory cannot be created.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            sealer: OnceLock::new(),
            enrolled_protector: None,
            clone_policy: None,
        })
    }

    /// Opens an enrolled cache at the configured protection level. Once sealed,
    /// the cache stays sealed even if a later configuration permits plaintext.
    ///
    /// # Errors
    ///
    /// Returns storage or key-protection failures. Each migrated file is
    /// replaced atomically, so an interrupted migration can be retried.
    pub fn for_enrolment(
        dir: &Path,
        require_encryption: bool,
        protector: Box<dyn Protector>,
    ) -> io::Result<Self> {
        let mut store = Self::open(dir)?;
        let protector = Arc::from(protector);
        store.enrolled_protector = Some(Arc::clone(&protector));
        let _upgrade = store.transaction()?;
        if !require_encryption
            && !dir.join("keyring").try_exists()?
            && !dir.join("sealed-v1").try_exists()?
        {
            return Ok(store);
        }
        let sealer = Arc::new(Sealer::open_shared(dir.to_owned(), protector)?);
        let store = store.sealed(sealer);
        let migrated = dir.join("sealed-v1");
        if !migrated.try_exists()? {
            // Startup discards a pending bundle left by an interrupted activation.
            store.remove(CacheFile::Pending)?;
            for file in [CacheFile::Active, CacheFile::Previous] {
                let bytes = match read_limited(&store.path(file), CACHE_LIMIT) {
                    // A file over the limit cannot be a valid policy. Startup
                    // still needs the other copy when this one is unreadable.
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => continue,
                    other => other?,
                };
                if let Some(bytes) = bytes {
                    if at_rest::looks_sealed(&bytes) {
                        // Previous versions could seal the entire envelope.
                        // Preserve unreadable generations for normal fallback.
                        if let Ok(Some(envelope)) = store.read(file) {
                            store.write(file, &envelope)?;
                        }
                    } else if !looks_encrypted(&bytes) {
                        store.write(file, &bytes)?;
                    }
                }
            }
            // Older diagnostic copies are optional and never participate in
            // recovery. Seal their verified framing on this same level transition.
            for (_, path) in store.history()? {
                if let Some(bytes) = read_limited(&path, CACHE_LIMIT)?
                    && !looks_encrypted(&bytes)
                {
                    store.write_path(&path, &bytes)?;
                }
            }
            write_atomic(dir, &migrated, b"1")?;
        }
        Ok(store)
    }

    pub(crate) fn with_clone_policy(
        mut self,
        policy: Option<crate::comms::identity::ClonePolicy>,
    ) -> Self {
        self.clone_policy = policy;
        self
    }

    /// The same store, sealing every cache file it writes and opening every
    /// one it reads with `sealer` (#326). A file that does not open reads
    /// as [`io::ErrorKind::InvalidData`], which the cache treats as
    /// unreadable, never as trusted.
    #[must_use]
    pub fn sealed(mut self, sealer: Arc<Sealer>) -> Self {
        self.sealer = OnceLock::from(sealer);
        self
    }

    // An administrative process may have enabled encryption after this service
    // opened a plaintext cache. Never write plaintext back across that boundary.
    fn current_sealer(&self) -> io::Result<Option<&Sealer>> {
        if self.sealer.get().is_none()
            && let Some(protector) = &self.enrolled_protector
            && (self.dir.join("keyring").try_exists()?
                || self.dir.join("sealed-v1").try_exists()?)
        {
            let sealer = Sealer::open_shared(self.dir.clone(), Arc::clone(protector))?;
            let _ = self.sealer.set(Arc::new(sealer));
        }
        Ok(self.sealer.get().map(AsRef::as_ref))
    }

    /// Serialises service and administrative cache operations across processes.
    pub(super) fn transaction(&self) -> io::Result<File> {
        exclusive(&self.dir, "transaction.lock")
    }

    /// The directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The path of a cache file.
    pub fn path(&self, file: CacheFile) -> PathBuf {
        self.dir.join(match file {
            CacheFile::Active => "active",
            CacheFile::Previous => "previous",
            CacheFile::Pending => "pending",
        })
    }

    /// Reads a whole cache file into memory, up to [`MAX_FILE_BYTES`].
    /// `Ok(None)` if it does not exist.
    ///
    /// # Errors
    ///
    /// The I/O error, or [`io::ErrorKind::InvalidData`] for a file over the
    /// limit.
    pub fn read(&self, file: CacheFile) -> io::Result<Option<Vec<u8>>> {
        let limit = CACHE_LIMIT;
        let Some(bytes) = read_limited(&self.path(file), limit)? else {
            return Ok(None);
        };
        match self.current_sealer()? {
            None => Ok(Some(bytes)),
            Some(sealer) => open_envelope(sealer, &bytes).map(Some),
        }
    }

    /// Replaces a cache file with `bytes`, durably.
    ///
    /// # Errors
    ///
    /// The I/O error. The old file, if any, is then unchanged.
    pub fn write(&self, file: CacheFile, bytes: &[u8]) -> io::Result<()> {
        self.write_path(&self.path(file), bytes)
    }

    fn write_path(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        match self.current_sealer()? {
            None => write_atomic(&self.dir, path, bytes),
            Some(sealer) => write_atomic(&self.dir, path, &seal_envelope(sealer, bytes)?),
        }
    }

    fn history(&self) -> io::Result<Vec<(u64, PathBuf)>> {
        let mut files = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(version) = name
                .to_str()
                .and_then(|n| n.strip_prefix("history-"))
                .and_then(|v| v.parse::<u64>().ok())
            {
                files.push((version, entry.path()));
            }
        }
        files.sort_unstable_by_key(|(version, _)| *version);
        Ok(files)
    }

    /// Keeps five verified generations for local diagnostics. These copies
    /// have no role in anti-rollback selection.
    pub(super) fn archive(&self, version: u64, envelope: &[u8]) -> io::Result<()> {
        self.write_path(&self.dir.join(format!("history-{version}")), envelope)?;
        let history = self.history()?;
        for (_, path) in history.iter().rev().skip(5) {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Keeps the most recent 512 administrative import records in the
    /// protected policy directory, including air-gapped runs without a service.
    pub(super) fn audit_import(&self, line: &str) -> io::Result<()> {
        let _lock = exclusive(&self.dir, "import-audit.lock")?;
        let path = self.dir.join("import-audit.log");
        let bytes = read_limited(&path, 256 * 1024)?.unwrap_or_default();
        let previous = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
        let last: Vec<_> = previous.lines().rev().take(511).collect();
        let mut text = String::new();
        for record in last.iter().rev() {
            text.push_str(record);
            text.push('\n');
        }
        text.push_str(line);
        text.push('\n');
        write_atomic(&self.dir, &path, text.as_bytes())
    }

    /// Renames `pending` over `active`, durably (ADR 0007 step 4).
    ///
    /// # Errors
    ///
    /// The I/O error. `active` is then unchanged.
    pub fn promote_pending(&self) -> io::Result<()> {
        replace_durably(
            &self.path(CacheFile::Pending),
            &self.path(CacheFile::Active),
            &self.dir,
        )
    }

    /// Deletes a cache file. A file that does not exist is not an error.
    ///
    /// # Errors
    ///
    /// Any other I/O error.
    pub fn remove(&self, file: CacheFile) -> io::Result<()> {
        match fs::remove_file(self.path(file)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}

/// Seals and opens cache files under the data keyring (#326, ADR 0017).
///
/// The keyring lives in `keyring` next to the cache files, protected by a
/// [`Protector`] (machine-scope DPAPI on Windows). Before each seal the
/// seal count is raised and the protected keyring written durably, so the
/// persisted count is never below the seals made. A keyring that is missing
/// or does not unprotect or decode is replaced by a new one: files sealed
/// under the old one no longer open and count as unreadable, so the cache
/// falls back as for any corrupt file (ADR 0018), and never trusts them.
#[derive(Debug)]
pub struct Sealer {
    path: PathBuf,
    dir: PathBuf,
    protector: Arc<dyn Protector>,
    ring: Mutex<KeyRing>,
}

impl Sealer {
    /// The keyring in `dir/keyring`, read or created.
    ///
    /// # Errors
    ///
    /// The I/O error if a new keyring cannot be written, or the secure
    /// random source fails.
    pub fn open(dir: impl Into<PathBuf>, protector: Box<dyn Protector>) -> io::Result<Self> {
        Self::open_shared(dir.into(), Arc::from(protector))
    }

    fn open_shared(dir: PathBuf, protector: Arc<dyn Protector>) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        let path = dir.join("keyring");
        let _lock = exclusive(&dir, "keyring.lock")?;
        let existing = Self::read_ring(&path, protector.as_ref())?;
        let fresh = existing.is_none();
        let ring = match existing {
            Some(ring) => ring,
            None => KeyRing::generate().map_err(io::Error::other)?,
        };
        let sealer = Self {
            path,
            dir,
            protector,
            ring: Mutex::new(ring),
        };
        if fresh {
            tracing::warn!(
                "the policy cache keyring was missing or unreadable; a new one was made"
            );
            let ring = sealer.ring();
            sealer.persist(&ring)?;
        }
        Ok(sealer)
    }

    fn read_ring(path: &Path, protector: &dyn Protector) -> io::Result<Option<KeyRing>> {
        let bytes = match read_limited(path, MAX_SECRET_BYTES) {
            Err(e) if e.kind() == io::ErrorKind::InvalidData => None,
            other => other?,
        };
        Ok(bytes
            .and_then(|b| protector.unprotect(&b, KEYRING_PURPOSE).ok())
            .and_then(|b| KeyRing::decode(&b).ok()))
    }

    fn ring(&self) -> std::sync::MutexGuard<'_, KeyRing> {
        self.ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn persist(&self, ring: &KeyRing) -> io::Result<()> {
        let blob = self.protector.protect(&ring.encode(), KEYRING_PURPOSE)?;
        write_atomic(&self.dir, &self.path, &blob)
    }

    /// Seals `plaintext`: reserves a seal, persists the keyring, then
    /// seals.
    ///
    /// # Errors
    ///
    /// The I/O error if the keyring cannot be persisted (nothing is then
    /// sealed), or the secure random source fails.
    pub fn seal(&self, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let _lock = exclusive(&self.dir, "keyring.lock")?;
        let mut ring = self.ring();
        // A concurrent administrative import can reserve or rotate this key.
        *ring = Self::read_ring(&self.path, self.protector.as_ref())?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "policy keyring unavailable")
        })?;
        ring.reserve().map_err(io::Error::other)?;
        self.persist(&ring)?;
        ring.seal(plaintext).map_err(io::Error::other)
    }

    /// Opens a sealed file.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] for a file that does not open.
    pub fn open_file(&self, sealed: &[u8]) -> io::Result<Vec<u8>> {
        let mut ring = self.ring();
        if let Ok(bytes) = ring.open(sealed) {
            return Ok(bytes);
        }
        // Another writer may have rotated the key since this store opened.
        if let Some(newer) = Self::read_ring(&self.path, self.protector.as_ref())? {
            *ring = newer;
        }
        ring.open(sealed)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/// Where the copies of the anti-rollback record are kept.
///
/// #225 asks for copies in separate stores (a DPAPI-protected file and a
/// registry mirror, later a TPM-sealed blob), so that replacing one is
/// detected by the others. [`ProtectedRecordStore`] keeps them (#326);
/// [`FileRecordStore`] keeps two plain files, for tests.
pub trait RecordStore: Send + Sync + fmt::Debug {
    /// Every copy, always in the same order. `None` for a copy that does not
    /// exist. A copy that exists but cannot be read is returned as empty
    /// bytes, which never unseal, so it counts as corrupt rather than
    /// missing.
    fn read(&self) -> Vec<Option<Vec<u8>>>;

    /// Writes `sealed` to every copy, trying them all.
    ///
    /// # Errors
    ///
    /// The first I/O error. Some copies may then hold the new value and
    /// some the old: startup tells that apart from tampering
    /// ([`RecordCopies::interrupted_activation`](palisade_proto::policy_bundle::record::RecordCopies::interrupted_activation)).
    fn write(&self, sealed: &[u8]) -> io::Result<()>;
}

/// Two record copies as files, `record.1` and `record.2`, in a directory.
/// A stand-in for #326's separate stores.
#[derive(Debug, Clone)]
pub struct FileRecordStore {
    dir: PathBuf,
}

impl FileRecordStore {
    const NAMES: [&'static str; 2] = ["record.1", "record.2"];

    /// The copies in `dir`, which is created if it does not exist.
    ///
    /// # Errors
    ///
    /// The I/O error if the directory cannot be created.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }
}

impl RecordStore for FileRecordStore {
    fn read(&self) -> Vec<Option<Vec<u8>>> {
        Self::NAMES
            .iter()
            .map(|name| {
                // One byte over the longest copy is enough to tell that a
                // copy is too long.
                read_limited(&self.dir.join(name), SEALED_LEN_WITH_FALLBACK as u64)
                    .unwrap_or_else(|_| Some(Vec::new()))
            })
            .collect()
    }

    fn write(&self, sealed: &[u8]) -> io::Result<()> {
        let mut first = Ok(());
        for name in Self::NAMES {
            let result = write_atomic(&self.dir, &self.dir.join(name), sealed);
            if first.is_ok() {
                first = result;
            }
        }
        first
    }
}

/// One place a record copy is kept: a file, a registry value, later a TPM
/// blob. Each holds opaque bytes.
pub trait RecordSlot: Send + Sync + fmt::Debug {
    /// The bytes, `Ok(None)` if absent.
    ///
    /// # Errors
    ///
    /// The I/O error for a copy that exists but cannot be read.
    fn read(&self) -> io::Result<Option<Vec<u8>>>;

    /// Replaces the bytes, durably.
    ///
    /// # Errors
    ///
    /// The I/O error.
    fn write(&self, bytes: &[u8]) -> io::Result<()>;
}

/// A record copy in a file, written atomically.
#[derive(Debug, Clone)]
pub struct FileSlot {
    path: PathBuf,
}

impl FileSlot {
    /// The copy at `path`. Its directory is created if it does not exist.
    ///
    /// # Errors
    ///
    /// The I/O error if the directory cannot be created.
    pub fn new(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        Ok(Self { path })
    }
}

impl RecordSlot for FileSlot {
    fn read(&self) -> io::Result<Option<Vec<u8>>> {
        read_limited(&self.path, MAX_SECRET_BYTES)
    }

    fn write(&self, bytes: &[u8]) -> io::Result<()> {
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        write_atomic(dir, &self.path, bytes)
    }
}

/// A record copy in a `REG_BINARY` value under `HKEY_LOCAL_MACHINE`. The
/// key must be writable by SYSTEM only (#220).
#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct RegistrySlot {
    key: String,
    value: String,
}

#[cfg(windows)]
impl RegistrySlot {
    /// The value `value` under `HKEY_LOCAL_MACHINE\<key>`.
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
        }
    }
}

/// A registry error as an I/O error.
#[cfg(windows)]
fn reg(e: impl fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

#[cfg(windows)]
impl RecordSlot for RegistrySlot {
    fn read(&self) -> io::Result<Option<Vec<u8>>> {
        // `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`.
        const NOT_FOUND: i32 = 0x8007_0002_u32.cast_signed();
        let key = match windows_registry::LOCAL_MACHINE.open(&self.key) {
            Ok(key) => key,
            Err(e) if e.code().0 == NOT_FOUND => return Ok(None),
            Err(e) => return Err(reg(e)),
        };
        match key.get_value(&self.value) {
            Ok(v) if v.ty() == windows_registry::Type::Bytes => {
                if v.len() as u64 > MAX_SECRET_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "record copy too long",
                    ));
                }
                Ok(Some(v.to_vec()))
            }
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "record copy is not REG_BINARY",
            )),
            Err(e) if e.code().0 == NOT_FOUND => Ok(None),
            Err(e) => Err(reg(e)),
        }
    }

    fn write(&self, bytes: &[u8]) -> io::Result<()> {
        windows_registry::LOCAL_MACHINE
            .create(&self.key)
            .map_err(reg)?
            .set_bytes(&self.value, windows_registry::Type::Bytes, bytes)
            .map_err(reg)
    }
}

/// The anti-rollback record copies, each protected by a [`Protector`]
/// (machine-scope DPAPI) and kept in its own [`RecordSlot`] (#326): a file
/// next to the cache and a registry mirror on Windows. A copy that does
/// not unprotect reads as corrupt, never as missing, so replacing or
/// damaging one is reported (`tamper.policy.rollback_suspected`).
#[derive(Debug)]
pub struct ProtectedRecordStore {
    slots: Vec<Box<dyn RecordSlot>>,
    protector: Box<dyn Protector>,
}

impl ProtectedRecordStore {
    /// Copies in `slots`, in this order, protected by `protector`.
    pub fn new(slots: Vec<Box<dyn RecordSlot>>, protector: Box<dyn Protector>) -> Self {
        Self { slots, protector }
    }

    /// Opens the service's protected record slots, preserving both legacy
    /// file copies. Windows also mirrors each write into the protected agent key.
    ///
    /// # Errors
    ///
    /// Returns an error if the record directory cannot be prepared.
    pub fn for_enrolment(dir: &Path, protector: Box<dyn Protector>) -> io::Result<Self> {
        Self::for_device(dir, protector, None)
    }

    pub(crate) fn for_device(
        dir: &Path,
        protector: Box<dyn Protector>,
        device: Option<palisade_proto::events::HostId>,
    ) -> io::Result<Self> {
        #[cfg(not(windows))]
        let _ = device;
        let first = FileSlot::new(dir.join("record.1"))?;
        let second = FileSlot::new(dir.join("record.2"))?;
        #[cfg(windows)]
        let mirror = {
            let value = device.map_or_else(
                || "PolicyRecord".to_owned(),
                |id| format!("PolicyRecord-{}", id.0),
            );
            let mirror = RegistrySlot::new(crate::bootstrap::SETTINGS_KEY, value);
            let _lock = exclusive(dir, "registry-migration.lock")?;
            let migrated = dir.join("registry-v1");
            if !migrated.try_exists()? {
                // The old writer protected a record once and copied the exact
                // blob to both slots. Seed only an absent new mirror with that
                // agreement. Startup still authenticates its MAC and target.
                if matches!(mirror.read(), Ok(None))
                    && let (Ok(Some(one)), Ok(Some(two))) = (first.read(), second.read())
                    && one == two
                    && protector.unprotect(&one, RECORD_PURPOSE).is_ok()
                {
                    mirror.write(&one)?;
                }
                write_atomic(dir, &migrated, b"1")?;
            }
            mirror
        };
        let slots: Vec<Box<dyn RecordSlot>> = vec![
            Box::new(first),
            Box::new(second),
            #[cfg(windows)]
            Box::new(mirror),
        ];
        Ok(Self::new(slots, protector))
    }

    /// The agent's copies on Windows: `dir/record` and the registry value
    /// `PolicyRecord` under `HKLM\<key>`, protected by DPAPI.
    ///
    /// # Errors
    ///
    /// The I/O error if `dir` cannot be created.
    #[cfg(windows)]
    pub fn windows(dir: &Path, key: &str) -> io::Result<Self> {
        Ok(Self::new(
            vec![
                Box::new(FileSlot::new(dir.join("record"))?),
                Box::new(RegistrySlot::new(key, "PolicyRecord")),
            ],
            super::protect::platform(),
        ))
    }
}

impl RecordStore for ProtectedRecordStore {
    fn read(&self) -> Vec<Option<Vec<u8>>> {
        self.slots
            .iter()
            .map(|slot| match slot.read() {
                Ok(None) => None,
                Ok(Some(blob)) => Some(
                    self.protector
                        .unprotect(&blob, RECORD_PURPOSE)
                        .unwrap_or_default(),
                ),
                // Exists but cannot be read: corrupt, not missing.
                Err(_) => Some(Vec::new()),
            })
            .collect()
    }

    fn write(&self, sealed: &[u8]) -> io::Result<()> {
        let blob = self.protector.protect(sealed, RECORD_PURPOSE)?;
        let mut first = Ok(());
        for slot in &self.slots {
            let result = slot.write(&blob);
            if first.is_ok() {
                first = result;
            }
        }
        first
    }
}

/// Reads at most `limit` bytes of `path`. `Ok(None)` if it does not exist.
pub(crate) fn read_limited(path: &Path, limit: u64) -> io::Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is over the {limit}-byte limit", path.display()),
        ));
    }
    Ok(Some(bytes))
}

/// Writes `bytes` to `<path>.tmp`, flushes it, then renames it over `path`.
pub(crate) fn write_atomic(dir: &Path, path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp = PathBuf::from(tmp_os);
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    replace_durably(&tmp, path, dir)
}

/// Renames `from` over `to`, and returns once the rename is on disk.
#[cfg(windows)]
pub(crate) fn replace_durably(from: &Path, to: &Path, _dir: &Path) -> io::Result<()> {
    crate::ffi::replace_file_durably(from, to)
}

/// Renames `from` over `to`, and returns once the rename is on disk.
#[cfg(not(windows))]
pub(crate) fn replace_durably(from: &Path, to: &Path, dir: &Path) -> io::Result<()> {
    fs::rename(from, to)?;
    File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_limited_refuses_a_file_over_the_limit() {
        let dir = super::super::tests::TempDir::new("limit");
        let path = dir.path().join("f");
        fs::write(&path, [0_u8; 5]).unwrap();
        assert_eq!(read_limited(&path, 5).unwrap().unwrap().len(), 5);
        let err = read_limited(&path, 4).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            read_limited(&dir.path().join("missing"), 4)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn writes_replace_and_leave_no_temporary_file() {
        let dir = super::super::tests::TempDir::new("write");
        let store = PolicyStore::open(dir.path().join("policy")).unwrap();
        store.write(CacheFile::Pending, b"one").unwrap();
        store.write(CacheFile::Pending, b"two").unwrap();
        store.promote_pending().unwrap();
        assert_eq!(store.read(CacheFile::Active).unwrap().unwrap(), b"two");
        assert!(store.read(CacheFile::Pending).unwrap().is_none());
        let names: Vec<_> = fs::read_dir(store.dir())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["active"]);
        store.remove(CacheFile::Active).unwrap();
        store.remove(CacheFile::Active).unwrap();
        assert!(store.read(CacheFile::Active).unwrap().is_none());
    }

    fn memory() -> Box<dyn Protector> {
        Box::new(super::super::protect::MemoryProtector::new().unwrap())
    }

    #[test]
    fn a_sealed_store_round_trips_and_never_writes_plaintext() {
        let dir = super::super::tests::TempDir::new("sealed");
        let sealer = Arc::new(Sealer::open(dir.path(), memory()).unwrap());
        let store = PolicyStore::open(dir.path().join("policy"))
            .unwrap()
            .sealed(Arc::clone(&sealer));
        store.write(CacheFile::Pending, b"envelope").unwrap();
        let raw = fs::read(store.path(CacheFile::Pending)).unwrap();
        assert!(at_rest::looks_sealed(&raw));
        assert!(!raw.windows(8).any(|w| w == b"envelope"));
        assert_eq!(
            store.read(CacheFile::Pending).unwrap().unwrap(),
            b"envelope"
        );
        store.promote_pending().unwrap();
        assert_eq!(store.read(CacheFile::Active).unwrap().unwrap(), b"envelope");
        assert_eq!(
            sealer
                .open_file(&fs::read(store.path(CacheFile::Active)).unwrap())
                .unwrap(),
            b"envelope"
        );

        // A plaintext or damaged file does not open: invalid data.
        fs::write(store.path(CacheFile::Previous), b"envelope").unwrap();
        assert_eq!(
            store.read(CacheFile::Previous).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(store.read(CacheFile::Pending).unwrap().is_none());
    }

    #[test]
    fn the_keyring_persists_its_seal_count_before_each_seal() {
        let dir = super::super::tests::TempDir::new("keyring");
        let protector = std::sync::Arc::new(super::super::protect::MemoryProtector::new().unwrap());
        #[derive(Debug)]
        struct Shared(std::sync::Arc<super::super::protect::MemoryProtector>);
        impl Protector for Shared {
            fn protect(&self, d: &[u8], p: &[u8]) -> io::Result<Vec<u8>> {
                self.0.protect(d, p)
            }
            fn unprotect(&self, d: &[u8], p: &[u8]) -> io::Result<Vec<u8>> {
                self.0.unprotect(d, p)
            }
        }
        let sealer = Sealer::open(dir.path(), Box::new(Shared(protector.clone()))).unwrap();
        let first = sealer.seal(b"one").unwrap();
        sealer.seal(b"two").unwrap();
        let read_count = || {
            let blob = fs::read(dir.path().join("keyring")).unwrap();
            KeyRing::decode(&protector.unprotect(&blob, KEYRING_PURPOSE).unwrap())
                .unwrap()
                .seals()
        };
        assert_eq!(read_count(), 2);
        // Reopened with the same protector: the same key, so old files open.
        let again = Sealer::open(dir.path(), Box::new(Shared(protector.clone()))).unwrap();
        assert_eq!(again.open_file(&first).unwrap(), b"one");
        again.seal(b"three").unwrap();
        assert_eq!(read_count(), 3);

        // A keyring that does not unprotect (another machine, or replaced)
        // is replaced: old files no longer open.
        let replaced = Sealer::open(dir.path(), memory()).unwrap();
        assert!(replaced.open_file(&first).is_err());

        // A keyring that cannot be persisted refuses to seal.
        let ro = super::super::tests::TempDir::new("keyring-ro");
        let s = Sealer::open(ro.path(), memory()).unwrap();
        fs::remove_file(ro.path().join("keyring")).unwrap();
        fs::create_dir(ro.path().join("keyring")).unwrap();
        fs::write(ro.path().join("keyring").join("x"), b"x").unwrap();
        assert!(s.seal(b"x").is_err());
    }

    #[test]
    fn protected_record_copies_read_back_and_damage_reads_as_corrupt() {
        let dir = super::super::tests::TempDir::new("protected-records");
        let slots: Vec<Box<dyn RecordSlot>> = vec![
            Box::new(FileSlot::new(dir.path().join("a/record")).unwrap()),
            Box::new(FileSlot::new(dir.path().join("b/record")).unwrap()),
        ];
        let store = ProtectedRecordStore::new(slots, memory());
        assert_eq!(store.read(), [None, None]);
        store.write(b"sealed").unwrap();
        assert_eq!(
            store.read(),
            [Some(b"sealed".to_vec()), Some(b"sealed".to_vec())]
        );
        let raw = fs::read(dir.path().join("a/record")).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"sealed"));
        // A copy replaced with one from elsewhere, or garbage, is corrupt.
        fs::write(dir.path().join("b/record"), b"sealed").unwrap();
        assert_eq!(store.read()[1], Some(Vec::new()));
        // One that cannot be read is corrupt too; the write still reaches
        // the other and reports the failure.
        fs::remove_file(dir.path().join("b/record")).unwrap();
        fs::create_dir(dir.path().join("b/record")).unwrap();
        fs::write(dir.path().join("b/record/x"), b"x").unwrap();
        assert_eq!(store.read()[1], Some(Vec::new()));
        assert!(store.write(b"next").is_err());
        assert_eq!(store.read()[0], Some(b"next".to_vec()));
        // A slot path with no parent still works.
        assert!(FileSlot::new("relative-record").is_ok());
    }

    #[test]
    fn a_record_copy_that_cannot_be_read_counts_as_corrupt() {
        let dir = super::super::tests::TempDir::new("records");
        let records = FileRecordStore::open(dir.path()).unwrap();
        assert_eq!(records.read(), [None, None]);
        records.write(b"sealed").unwrap();
        assert_eq!(
            records.read(),
            [Some(b"sealed".to_vec()), Some(b"sealed".to_vec())]
        );
        // A directory where a copy should be cannot be read as a file.
        fs::remove_file(dir.path().join("record.2")).unwrap();
        fs::create_dir(dir.path().join("record.2")).unwrap();
        assert_eq!(records.read(), [Some(b"sealed".to_vec()), Some(Vec::new())]);
        // The write still reaches the first copy, and reports the failure.
        assert!(records.write(b"next").is_err());
        assert_eq!(records.read()[0], Some(b"next".to_vec()));
    }
}
