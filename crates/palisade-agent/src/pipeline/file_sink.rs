//! Rotating local JSON-lines event sink (`FileSink`, #197).
//!
//! Writes every kept canonical event as one JSON line independent of server
//! reachability. Defaults to 10 files × 50 MiB (500 MiB total cap). When a
//! write would push the active file past `max_file_bytes`, files rotate:
//! `events.jsonl.(n-2)` → `events.jsonl.(n-1)`, …, `events.jsonl` →
//! `events.jsonl.1`, and a fresh `events.jsonl` is opened.

#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Default number of rotated JSON-lines event files kept (#197: 10×50 MiB).
pub const DEFAULT_FILE_SINK_FILES: usize = 10;
/// Default maximum size of each rotated JSON-lines event file (50 MiB, #197).
pub const DEFAULT_FILE_SINK_BYTES: u64 = 50 * 1024 * 1024;
/// Active file name inside the sink directory.
pub const FILE_SINK_NAME: &str = "events.jsonl";

/// A local fallback output that mirrors kept canonical events independent of
/// server reachability (#197).
pub trait LocalEventSink: Send + Sync {
    /// Writes one canonical JSON event (without trailing newline).
    ///
    /// # Errors
    ///
    /// Underlying output failure.
    fn write_event(&self, canonical_json: &[u8]) -> io::Result<()>;

    /// Flushes buffered writes to the underlying output.
    ///
    /// # Errors
    ///
    /// Underlying flush failure.
    fn flush(&self) -> io::Result<()>;
}

/// Configuration for [`FileSink`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileSinkConfig {
    /// Directory where rotated `events.jsonl*` files are written.
    pub dir: PathBuf,
    /// Maximum number of files kept, including the active file (default 10).
    pub max_files: usize,
    /// Maximum bytes per file before rotating (default 50 MiB).
    pub max_file_bytes: u64,
}

impl FileSinkConfig {
    /// Default 10 × 50 MiB rotating configuration in `dir`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            max_files: DEFAULT_FILE_SINK_FILES,
            max_file_bytes: DEFAULT_FILE_SINK_BYTES,
        }
    }
}

/// Counters reported by [`FileSink::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileSinkStats {
    /// Total JSON event lines written.
    pub events_written: u64,
    /// Total bytes written across all rotations.
    pub bytes_written: u64,
    /// Number of rotations performed.
    pub rotations: u64,
}

#[derive(Debug)]
struct State {
    dir: PathBuf,
    max_files: usize,
    max_file_bytes: u64,
    file: Option<File>,
    size: u64,
    stats: FileSinkStats,
}

/// Size- and count-capped rotating local JSON-lines event sink (#197).
#[derive(Debug)]
pub struct FileSink {
    state: Mutex<State>,
}

impl FileSink {
    /// Opens a rotating JSON-lines sink using `config` (creating `config.dir`
    /// if missing). Zero caps are raised to 1.
    ///
    /// # Errors
    ///
    /// If the directory cannot be created or the active file cannot be opened.
    pub fn open(config: FileSinkConfig) -> io::Result<Self> {
        fs::create_dir_all(&config.dir)?;
        let (file, size) = open_active(&config.dir)?;
        Ok(Self {
            state: Mutex::new(State {
                dir: config.dir,
                max_files: config.max_files.max(1),
                max_file_bytes: config.max_file_bytes.max(1),
                file: Some(file),
                size,
                stats: FileSinkStats::default(),
            }),
        })
    }

    /// Opens a sink with the default 10 × 50 MiB rotation in `dir`.
    ///
    /// # Errors
    ///
    /// If the directory cannot be created or the active file cannot be opened.
    pub fn open_default(dir: impl Into<PathBuf>) -> io::Result<Self> {
        Self::open(FileSinkConfig::new(dir))
    }

    /// Path of the `index`-th file: `0` is `events.jsonl`, `1` is
    /// `events.jsonl.1`, and so on.
    #[must_use]
    pub fn path(dir: &Path, index: usize) -> PathBuf {
        if index == 0 {
            dir.join(FILE_SINK_NAME)
        } else {
            dir.join(format!("{FILE_SINK_NAME}.{index}"))
        }
    }

    /// Current counters.
    #[must_use]
    pub fn stats(&self) -> FileSinkStats {
        self.lock().stats
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn open_active(dir: &Path) -> io::Result<(File, u64)> {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(FileSink::path(dir, 0))?;
    let size = file.metadata()?.len();
    Ok((file, size))
}

impl State {
    fn rotate(&mut self) -> io::Result<()> {
        if let Some(mut f) = self.file.take() {
            let _ = f.flush();
        }
        let last = self.max_files - 1;
        if last == 0 {
            match fs::remove_file(FileSink::path(&self.dir, 0)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        } else {
            // Remove oldest file first so rename works cleanly on Windows too.
            match fs::remove_file(FileSink::path(&self.dir, last)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            for index in (0..last).rev() {
                let from = FileSink::path(&self.dir, index);
                let to = FileSink::path(&self.dir, index + 1);
                match fs::rename(&from, &to) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
        }
        let (file, size) = open_active(&self.dir)?;
        self.file = Some(file);
        self.size = size;
        self.stats.rotations = self.stats.rotations.saturating_add(1);
        Ok(())
    }

    fn write_line(&mut self, canonical_json: &[u8]) -> io::Result<()> {
        let line_len = u64::try_from(canonical_json.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        if self.file.is_none()
            || (self.size > 0 && self.size.saturating_add(line_len) > self.max_file_bytes)
        {
            self.rotate()?;
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("event file sink is not open"))?;
        file.write_all(canonical_json)?;
        file.write_all(b"\n")?;
        self.size = self.size.saturating_add(line_len);
        self.stats.events_written = self.stats.events_written.saturating_add(1);
        self.stats.bytes_written = self.stats.bytes_written.saturating_add(line_len);
        Ok(())
    }
}

impl LocalEventSink for FileSink {
    fn write_event(&self, canonical_json: &[u8]) -> io::Result<()> {
        self.lock().write_line(canonical_json)
    }

    fn flush(&self) -> io::Result<()> {
        match self.lock().file.as_mut() {
            Some(file) => file.flush(),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_sink_rotates_and_enforces_size_and_file_count_caps() {
        let dir = std::env::temp_dir().join(format!("palisade-file-sink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sink = FileSink::open(FileSinkConfig {
            dir: dir.clone(),
            max_files: 3,
            max_file_bytes: 25,
        })
        .unwrap();
        // Each line is 12 bytes (`{"seq":00}\n` = 11 bytes), so 2 lines fit per 25-byte file.
        for i in 0..8 {
            let line = format!(r#"{{"seq":{i:02}}}"#);
            sink.write_event(line.as_bytes()).unwrap();
        }
        sink.flush().unwrap();
        let stats = sink.stats();
        assert_eq!(stats.events_written, 8);
        assert_eq!(stats.rotations, 3);
        // Only 3 files exist: events.jsonl, events.jsonl.1, events.jsonl.2 (never .3).
        assert!(FileSink::path(&dir, 0).exists());
        assert!(FileSink::path(&dir, 1).exists());
        assert!(FileSink::path(&dir, 2).exists());
        assert!(!FileSink::path(&dir, 3).exists());
        assert_eq!(
            fs::read_to_string(FileSink::path(&dir, 0)).unwrap(),
            "{\"seq\":06}\n{\"seq\":07}\n"
        );
        assert_eq!(
            fs::read_to_string(FileSink::path(&dir, 1)).unwrap(),
            "{\"seq\":04}\n{\"seq\":05}\n"
        );
        assert_eq!(
            fs::read_to_string(FileSink::path(&dir, 2)).unwrap(),
            "{\"seq\":02}\n{\"seq\":03}\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_config_uses_ten_by_fifty_mib() {
        let cfg = FileSinkConfig::new("/tmp/x");
        assert_eq!(cfg.max_files, 10);
        assert_eq!(cfg.max_file_bytes, 50 * 1024 * 1024);
    }
}
