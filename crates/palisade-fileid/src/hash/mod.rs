//! Whole-file ("flat") streaming hashes, cache, concurrency limiter, and metrics (#46).

#![forbid(unsafe_code)]

pub mod cache;
pub mod limit;
mod mac;
pub mod metrics;
pub mod stamp;

pub use cache::{
    CacheConfig, CacheRecord, CacheValue, FileLocation, FlatTier, HashCache, HashVerifyMode,
    ImageTier, Miss, RecordError, Through, ThroughError, ValueSource, hash_through,
};
pub use limit::{HashLimiter, HashPermit, default_max_parallel_hashes};
pub use mac::{MAC_LEN, MIN_KEY_LEN, MacKey, MacKeyTooShort};
pub use metrics::{HashMetrics, HashMetricsSnapshot};
pub use stamp::{FileKey, FileStamp, FileTime};

use std::cell::RefCell;
use std::fmt;
use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::ops::{BitOr, BitOrAssign};
use std::path::Path;

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha384, Sha512};

/// Supported flat-hash algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HashAlgorithm {
    /// SHA-256, primary file identity.
    Sha256,
    /// SHA-1 (interop only; not collision resistant).
    Sha1,
    /// MD5 (interop only; not collision resistant).
    Md5,
    /// SHA-384 (optional).
    Sha384,
    /// SHA-512 (optional).
    Sha512,
}

impl HashAlgorithm {
    /// All algorithms in reporting order.
    pub const ALL: [Self; 5] = [
        Self::Sha256,
        Self::Sha1,
        Self::Md5,
        Self::Sha384,
        Self::Sha512,
    ];

    /// Digest length in bytes.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha1 => 20,
            Self::Md5 => 16,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// Lowercase algorithm name (e.g. `"sha256"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha1 => "sha1",
            Self::Md5 => "md5",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }

    /// Returns whether the algorithm is collision resistant (`false` for SHA-1 and MD5).
    #[must_use]
    pub const fn is_collision_resistant(self) -> bool {
        !matches!(self, Self::Sha1 | Self::Md5)
    }

    const fn bit(self) -> u8 {
        match self {
            Self::Sha256 => 1,
            Self::Sha1 => 1 << 1,
            Self::Md5 => 1 << 2,
            Self::Sha384 => 1 << 3,
            Self::Sha512 => 1 << 4,
        }
    }
}

impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Bitflag set of [`HashAlgorithm`]s.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AlgorithmSet(u8);

impl AlgorithmSet {
    /// Empty set.
    pub const EMPTY: Self = Self(0);
    /// SHA-256 only.
    pub const SHA256: Self = Self(HashAlgorithm::Sha256.bit());
    /// SHA-1 only.
    pub const SHA1: Self = Self(HashAlgorithm::Sha1.bit());
    /// MD5 only.
    pub const MD5: Self = Self(HashAlgorithm::Md5.bit());
    /// SHA-384 only.
    pub const SHA384: Self = Self(HashAlgorithm::Sha384.bit());
    /// SHA-512 only.
    pub const SHA512: Self = Self(HashAlgorithm::Sha512.bit());
    /// Every supported algorithm.
    pub const ALL: Self = Self(0b1_1111);
    /// Default set: SHA-256, SHA-1, and MD5.
    pub const DEFAULT: Self = Self(Self::SHA256.0 | Self::SHA1.0 | Self::MD5.0);

    /// Returns whether `alg` is included.
    #[must_use]
    pub const fn contains(self, alg: HashAlgorithm) -> bool {
        self.0 & alg.bit() != 0
    }

    /// Inserts `alg` into the set.
    pub fn insert(&mut self, alg: HashAlgorithm) {
        self.0 |= alg.bit();
    }

    /// Returns whether no algorithms are selected.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Iterates over selected algorithms in [`HashAlgorithm::ALL`] order.
    pub fn iter(self) -> impl Iterator<Item = HashAlgorithm> {
        HashAlgorithm::ALL
            .into_iter()
            .filter(move |alg| self.contains(*alg))
    }
}

impl Default for AlgorithmSet {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl BitOr for AlgorithmSet {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for AlgorithmSet {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl From<HashAlgorithm> for AlgorithmSet {
    fn from(alg: HashAlgorithm) -> Self {
        Self(alg.bit())
    }
}

impl FromIterator<HashAlgorithm> for AlgorithmSet {
    fn from_iter<I: IntoIterator<Item = HashAlgorithm>>(iter: I) -> Self {
        let mut set = Self::EMPTY;
        for alg in iter {
            set.insert(alg);
        }
        set
    }
}

impl fmt::Debug for AlgorithmSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

/// Algorithm-tagged raw digest bytes (`Display` prints lowercase hex).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest {
    alg: HashAlgorithm,
    bytes: Vec<u8>,
}

impl Digest {
    /// Constructs a digest from raw bytes, validating its length.
    pub fn new(alg: HashAlgorithm, bytes: &[u8]) -> Result<Self, DigestError> {
        if bytes.len() != alg.digest_len() {
            return Err(DigestError::WrongLength {
                alg,
                expected: alg.digest_len(),
                actual: bytes.len(),
            });
        }
        Ok(Self {
            alg,
            bytes: bytes.to_vec(),
        })
    }

    /// Parses upper- or lowercase hex (optional `0x`/`0X` prefix) for `alg`.
    pub fn parse(alg: HashAlgorithm, text: &str) -> Result<Self, DigestError> {
        let hex = text
            .strip_prefix("0x")
            .or_else(|| text.strip_prefix("0X"))
            .unwrap_or(text);
        let expected = alg.digest_len().saturating_mul(2);
        if hex.len() != expected {
            return Err(DigestError::WrongHexLength {
                alg,
                expected,
                actual: hex.len(),
            });
        }
        let mut bytes = Vec::with_capacity(alg.digest_len());
        for (pair_index, &[hi, lo]) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let index = pair_index.saturating_mul(2);
            let hi = hex_value(hi).ok_or(DigestError::InvalidHex { index })?;
            let lo = hex_value(lo).ok_or(DigestError::InvalidHex {
                index: index.saturating_add(1),
            })?;
            bytes.push((hi << 4) | lo);
        }
        Ok(Self { alg, bytes })
    }

    /// Hash algorithm of this digest.
    #[must_use]
    pub const fn algorithm(&self) -> HashAlgorithm {
        self.alg
    }

    /// Raw digest bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.bytes {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{self}", self.alg)
    }
}

const fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Error returned when constructing or parsing a [`Digest`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DigestError {
    /// Raw byte slice length did not match the algorithm.
    WrongLength {
        /// Target algorithm.
        alg: HashAlgorithm,
        /// Expected byte length.
        expected: usize,
        /// Actual byte length supplied.
        actual: usize,
    },
    /// Hex text length (excluding optional `0x` prefix) did not match the algorithm.
    WrongHexLength {
        /// Target algorithm.
        alg: HashAlgorithm,
        /// Expected hex digit count.
        expected: usize,
        /// Actual character count supplied.
        actual: usize,
    },
    /// Non-hex character encountered at `index` (after optional `0x` prefix).
    InvalidHex {
        /// Byte index of the invalid character.
        index: usize,
    },
}

crate::impl_display_error!(DigestError => {
    Self::WrongLength { alg, expected, actual } => "{alg} digest must be {expected} bytes, got {actual}";
    Self::WrongHexLength { alg, expected, actual } => "{alg} digest must be {expected} hex digits, got {actual} characters";
    Self::InvalidHex { index } => "invalid hex digit at index {index}";
});

/// Whole-file hashes computed for one input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatHashes {
    /// Number of bytes hashed.
    pub size: u64,
    /// True if the input was 0 bytes (never trust as a unique identity).
    pub empty: bool,
    /// Computed digests in [`HashAlgorithm::ALL`] order.
    pub digests: Vec<Digest>,
}

impl FlatHashes {
    /// Returns the digest for `alg`, if computed.
    #[must_use]
    pub fn get(&self, alg: HashAlgorithm) -> Option<&Digest> {
        self.digests.iter().find(|d| d.alg == alg)
    }
}

/// Single-pass streaming hasher across multiple selected algorithms.
#[derive(Clone)]
pub struct MultiHasher {
    sha256: Option<Sha256>,
    sha1: Option<Sha1>,
    md5: Option<Md5>,
    sha384: Option<Sha384>,
    sha512: Option<Sha512>,
    size: u64,
}

impl MultiHasher {
    /// Creates a hasher for all algorithms in `set`.
    #[must_use]
    pub fn new(set: AlgorithmSet) -> Self {
        Self {
            sha256: set.contains(HashAlgorithm::Sha256).then(Sha256::new),
            sha1: set.contains(HashAlgorithm::Sha1).then(Sha1::new),
            md5: set.contains(HashAlgorithm::Md5).then(Md5::new),
            sha384: set.contains(HashAlgorithm::Sha384).then(Sha384::new),
            sha512: set.contains(HashAlgorithm::Sha512).then(Sha512::new),
            size: 0,
        }
    }

    /// Feeds the next chunk to every active algorithm.
    pub fn update(&mut self, chunk: &[u8]) {
        if let Some(h) = &mut self.sha256 {
            h.update(chunk);
        }
        if let Some(h) = &mut self.sha1 {
            h.update(chunk);
        }
        if let Some(h) = &mut self.md5 {
            h.update(chunk);
        }
        if let Some(h) = &mut self.sha384 {
            h.update(chunk);
        }
        if let Some(h) = &mut self.sha512 {
            h.update(chunk);
        }
        let len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        self.size = self.size.saturating_add(len);
    }

    /// Total bytes fed so far.
    #[must_use]
    pub const fn bytes_hashed(&self) -> u64 {
        self.size
    }

    /// Finalises every selected digest.
    #[must_use]
    pub fn finalize(self) -> FlatHashes {
        let mut digests = Vec::with_capacity(5);
        if let Some(h) = self.sha256 {
            digests.push(finished(HashAlgorithm::Sha256, &h.finalize()));
        }
        if let Some(h) = self.sha1 {
            digests.push(finished(HashAlgorithm::Sha1, &h.finalize()));
        }
        if let Some(h) = self.md5 {
            digests.push(finished(HashAlgorithm::Md5, &h.finalize()));
        }
        if let Some(h) = self.sha384 {
            digests.push(finished(HashAlgorithm::Sha384, &h.finalize()));
        }
        if let Some(h) = self.sha512 {
            digests.push(finished(HashAlgorithm::Sha512, &h.finalize()));
        }
        FlatHashes {
            size: self.size,
            empty: self.size == 0,
            digests,
        }
    }
}

fn finished(alg: HashAlgorithm, out: &[u8]) -> Digest {
    debug_assert_eq!(out.len(), alg.digest_len());
    Digest {
        alg,
        bytes: out.to_vec(),
    }
}

impl fmt::Debug for MultiHasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut set = AlgorithmSet::EMPTY;
        if self.sha256.is_some() {
            set.insert(HashAlgorithm::Sha256);
        }
        if self.sha1.is_some() {
            set.insert(HashAlgorithm::Sha1);
        }
        if self.md5.is_some() {
            set.insert(HashAlgorithm::Md5);
        }
        if self.sha384.is_some() {
            set.insert(HashAlgorithm::Sha384);
        }
        if self.sha512.is_some() {
            set.insert(HashAlgorithm::Sha512);
        }
        f.debug_struct("MultiHasher")
            .field("algorithms", &set)
            .field("bytes_hashed", &self.size)
            .finish()
    }
}

#[derive(Clone, Default)]
pub(crate) struct Sha256Stream(Sha256);

impl Sha256Stream {
    pub(crate) fn update(&mut self, chunk: &[u8]) {
        self.0.update(chunk);
    }

    pub(crate) fn finish(self) -> Digest {
        finished(HashAlgorithm::Sha256, &self.0.finalize())
    }
}

pub(crate) fn sha256_of(data: &[u8]) -> Digest {
    let mut h = Sha256Stream::default();
    h.update(data);
    h.finish()
}

/// Hashes an in-memory byte slice.
#[must_use]
pub fn hash_bytes(data: &[u8], set: AlgorithmSet) -> FlatHashes {
    let mut hasher = MultiHasher::new(set);
    hasher.update(data);
    hasher.finalize()
}

/// Minimum allowed read buffer size (64 KiB).
pub const MIN_BUFFER_SIZE: usize = 64 * 1024;
/// Maximum allowed read buffer size (8 MiB).
pub const MAX_BUFFER_SIZE: usize = 8 * 1024 * 1024;
/// Default read buffer size (1 MiB).
pub const DEFAULT_BUFFER_SIZE: usize = 1024 * 1024;
/// Default maximum hashed file size (4 GiB).
pub const DEFAULT_MAX_HASH_SIZE: u64 = 4 * 1024 * 1024 * 1024;

/// Configuration for [`hash_reader`] and [`hash_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashOptions {
    /// Algorithms to compute (default [`AlgorithmSet::DEFAULT`]).
    pub algorithms: AlgorithmSet,
    /// Read buffer size in `MIN_BUFFER_SIZE..=MAX_BUFFER_SIZE` (default 1 MiB).
    pub buffer_size: usize,
    /// Inputs larger than this return [`HashStatus::TooLarge`] (default 4 GiB).
    pub max_hash_size: u64,
}

impl Default for HashOptions {
    fn default() -> Self {
        Self {
            algorithms: AlgorithmSet::DEFAULT,
            buffer_size: DEFAULT_BUFFER_SIZE,
            max_hash_size: DEFAULT_MAX_HASH_SIZE,
        }
    }
}

impl HashOptions {
    pub(crate) fn validate(&self) -> Result<(), HashError> {
        if !(MIN_BUFFER_SIZE..=MAX_BUFFER_SIZE).contains(&self.buffer_size) {
            return Err(HashError::InvalidBufferSize(self.buffer_size));
        }
        if self.algorithms.is_empty() {
            return Err(HashError::NoAlgorithms);
        }
        Ok(())
    }
}

/// Outcome of hashing a file or stream.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HashStatus {
    /// All selected digests were computed.
    Complete(FlatHashes),
    /// Input exceeded [`HashOptions::max_hash_size`].
    TooLarge {
        /// Configured byte limit.
        limit: u64,
    },
    /// File was intentionally skipped (see [`skip_for_inventory`]).
    Deferred(DeferReason),
    /// File kept changing during every hashing attempt.
    Unstable,
}

/// Reason a file was deferred without reading ([`HashStatus::Deferred`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DeferReason {
    /// Cloud placeholder that would be recalled on read.
    CloudPlaceholder,
}

/// Windows `FILE_ATTRIBUTE_OFFLINE`.
pub const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
/// Windows `FILE_ATTRIBUTE_RECALL_ON_OPEN`.
pub const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
/// Windows `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`.
pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

/// Purpose of hashing, used to decide whether cloud placeholders may be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashPurpose {
    /// Background inventory scan (skips cloud placeholders).
    Inventory,
    /// Execution-time decision (always hashes).
    Execution,
}

/// Returns `Some(DeferReason::CloudPlaceholder)` for offline/recall placeholders during inventory.
#[must_use]
pub const fn skip_for_inventory(attributes: u32, purpose: HashPurpose) -> Option<DeferReason> {
    let placeholder = attributes
        & (FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
        != 0;
    match purpose {
        HashPurpose::Inventory if placeholder => Some(DeferReason::CloudPlaceholder),
        _ => None,
    }
}

/// Error returned while hashing a file or stream.
#[derive(Debug)]
#[non_exhaustive]
pub enum HashError {
    /// [`HashOptions::buffer_size`] outside `MIN_BUFFER_SIZE..=MAX_BUFFER_SIZE`.
    InvalidBufferSize(usize),
    /// [`HashOptions::algorithms`] is empty.
    NoAlgorithms,
    /// Path is not a regular file.
    NotAFile,
    /// File length changed while being read.
    SizeChanged {
        /// Metadata length before reading.
        expected: u64,
        /// Bytes actually read.
        actual: u64,
    },
    /// Underlying I/O error.
    Io(io::Error),
}

crate::impl_display!(HashError => {
    Self::InvalidBufferSize(size) => "hash buffer size {size} is outside {MIN_BUFFER_SIZE}..={MAX_BUFFER_SIZE} bytes";
    Self::NoAlgorithms => "no hash algorithms selected";
    Self::NotAFile => "not a regular file";
    Self::SizeChanged { expected, actual } => "file changed size while being hashed: expected {expected} bytes, read {actual}";
    Self::Io(e) => "read failed while hashing: {e}";
});

impl std::error::Error for HashError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for HashError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

thread_local! {
    static READ_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn with_read_buffer<R>(size: usize, f: impl FnOnce(&mut [u8]) -> R) -> R {
    if size > DEFAULT_BUFFER_SIZE {
        let mut buf = vec![0_u8; size];
        return f(&mut buf);
    }
    let mut buf = READ_SCRATCH
        .try_with(|c| c.borrow_mut().split_off(0))
        .unwrap_or_default();
    if buf.len() < size {
        buf.resize(size, 0);
    } else {
        buf.truncate(size);
    }
    let res = f(&mut buf);
    let _ = READ_SCRATCH.try_with(|c| {
        let mut slot = c.borrow_mut();
        if slot.capacity() < buf.capacity() {
            *slot = buf;
        }
    });
    res
}

/// Streams `reader` through all selected algorithms in a single pass.
pub fn hash_reader<R: Read>(mut reader: R, options: &HashOptions) -> Result<HashStatus, HashError> {
    options.validate()?;
    with_read_buffer(options.buffer_size, |buffer| {
        let mut hasher = MultiHasher::new(options.algorithms);
        loop {
            let n = match reader.read(buffer) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(HashError::Io(e)),
            };
            let chunk = buffer.get(..n).ok_or_else(|| {
                HashError::Io(io::Error::new(
                    ErrorKind::InvalidData,
                    "reader reported more bytes than the buffer holds",
                ))
            })?;
            let len = u64::try_from(n).unwrap_or(u64::MAX);
            let over = hasher
                .bytes_hashed()
                .checked_add(len)
                .is_none_or(|total| total > options.max_hash_size);
            if over {
                return Ok(HashStatus::TooLarge {
                    limit: options.max_hash_size,
                });
            }
            hasher.update(chunk);
        }
        Ok(HashStatus::Complete(hasher.finalize()))
    })
}

/// Hashes the regular file at `path` without blocking on FIFOs.
pub fn hash_file(path: &Path, options: &HashOptions) -> Result<HashStatus, HashError> {
    options.validate()?;
    if !std::fs::metadata(path)?.is_file() {
        return Err(HashError::NotAFile);
    }
    let file = open_without_blocking(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(HashError::NotAFile);
    }
    if metadata.len() > options.max_hash_size {
        return Ok(HashStatus::TooLarge {
            limit: options.max_hash_size,
        });
    }
    hash_reader(file, options)
}

/// Opens `path` for reading with `O_NONBLOCK` on Unix so FIFOs do not stall.
pub fn open_without_blocking(path: &Path) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithms_hex_and_options() {
        assert_eq!(
            AlgorithmSet::default().iter().collect::<Vec<_>>(),
            [
                HashAlgorithm::Sha256,
                HashAlgorithm::Sha1,
                HashAlgorithm::Md5
            ]
        );
        assert_eq!(AlgorithmSet::ALL.iter().count(), 5);
        assert!(AlgorithmSet::EMPTY.is_empty());
        let built: AlgorithmSet = [HashAlgorithm::Sha512, HashAlgorithm::Sha256]
            .into_iter()
            .collect();
        assert_eq!(built, AlgorithmSet::SHA256 | AlgorithmSet::SHA512);
        assert_eq!(format!("{built:?}"), "{Sha256, Sha512}");

        for (alg, cr) in [
            (HashAlgorithm::Sha256, true),
            (HashAlgorithm::Sha384, true),
            (HashAlgorithm::Sha512, true),
            (HashAlgorithm::Sha1, false),
            (HashAlgorithm::Md5, false),
        ] {
            assert_eq!(alg.is_collision_resistant(), cr);
        }
        assert_eq!(
            (*b"0fFg").map(hex_value),
            [Some(0), Some(15), Some(15), None]
        );

        let mut opts = HashOptions {
            buffer_size: MIN_BUFFER_SIZE - 1,
            ..HashOptions::default()
        };
        assert!(matches!(
            hash_reader(&b""[..], &opts),
            Err(HashError::InvalidBufferSize(_))
        ));
        opts.buffer_size = MAX_BUFFER_SIZE + 1;
        assert!(matches!(
            hash_reader(&b""[..], &opts),
            Err(HashError::InvalidBufferSize(_))
        ));
        opts.buffer_size = MIN_BUFFER_SIZE;
        opts.algorithms = AlgorithmSet::EMPTY;
        assert!(matches!(
            hash_reader(&b""[..], &opts),
            Err(HashError::NoAlgorithms)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn open_does_not_block_on_a_swapped_in_fifo() {
        let dir = std::env::temp_dir().join(format!("palisade-fileid-race-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("pipe");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let (tx, rx) = std::sync::mpsc::channel();
        let path = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(
                open_without_blocking(&path)
                    .and_then(|f| f.metadata())
                    .map(|m| m.is_file()),
            );
        });
        assert!(
            !rx.recv_timeout(std::time::Duration::from_secs(10))
                .expect("opening a FIFO blocked")
                .unwrap()
        );
        let file = dir.join("data");
        std::fs::write(&file, b"abc").unwrap();
        let mut text = String::new();
        open_without_blocking(&file)
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "abc");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
