use std::{fs, path::Path};

/// Reads a regular file of at most `limit` bytes through one handle. The
/// handle is opened without blocking (a FIFO cannot hang the read) and must
/// be a regular file; the length is checked on that handle and the read is
/// bounded, so a file that grows, or a device that reports length 0,
/// cannot exceed `limit`.
pub(crate) fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".to_owned());
    }
    if meta.len() > limit {
        return Err(format!("{} bytes is over the limit of {limit}", meta.len()));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != meta.len() {
        return Err("the file changed while it was read".to_owned());
    }
    Ok(bytes)
}
