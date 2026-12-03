//! Interruptible content reads for background identification.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::num::NonZeroUsize;

use crate::authenticode::{ImageHashOptions, ImageHashStatus, hash_image_reader};
use crate::hash::HashError;

const MAX_CHUNK: usize = 64 * 1024;

/// Grants bytes before each disk read and accounts for bytes read; `None` abandons the identity.
pub trait ContentReadBudget {
    /// Allows up to this many bytes, or pauses the file for later replay.
    fn grant(&mut self, requested: NonZeroUsize) -> Option<NonZeroUsize>;
    /// Checks whether to stop work on bytes already buffered in memory.
    fn cancelled(&mut self) -> bool;
    /// Accounts for bytes actually read, including reads from an incomplete file.
    fn record(&mut self, bytes: u64);
}

pub(super) struct BudgetedFile<'a> {
    pub file: &'a mut File,
    pub budget: &'a mut dyn ContentReadBudget,
    pub paused: bool,
}

impl Read for BudgetedFile<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(request) = NonZeroUsize::new(buf.len().min(MAX_CHUNK)) else {
            return Ok(0);
        };
        if !self.paused
            && let Some(grant) = self.budget.grant(request)
        {
            let (chunk, _) = buf.split_at_mut(request.min(grant).get());
            let n = self.file.read(chunk)?;
            self.budget.record(n as u64);
            return Ok(n);
        }
        self.paused = true;
        Err(io::Error::other("background read paused"))
    }
}

impl Seek for BudgetedFile<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.file.seek(pos)
    }
}

impl BudgetedFile<'_> {
    pub fn hash_snapshot(
        &mut self,
        bytes: &[u8],
        len: u64,
        options: &ImageHashOptions,
    ) -> Option<Result<ImageHashStatus, HashError>> {
        let reader = Snapshot {
            bytes,
            budget: self.budget,
            paused: &mut self.paused,
        };
        let result = hash_image_reader(reader, len, options);
        (!self.paused).then_some(result)
    }
}

struct Snapshot<'a> {
    bytes: &'a [u8],
    budget: &'a mut dyn ContentReadBudget,
    paused: &'a mut bool,
}

impl Read for Snapshot<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.budget.cancelled() {
            *self.paused = true;
            return Err(io::Error::other("background hash paused"));
        }
        let len = buf.len().min(MAX_CHUNK);
        let (chunk, _) = buf.split_at_mut(len);
        self.bytes.read(chunk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{
        IdentifyError, IdentityContext, Tiers, identify_open, identify_open_with_read_budget,
    };
    use std::path::Path;

    #[derive(Default)]
    struct Trace {
        bytes: u64,
        pause_hash: bool,
    }
    impl ContentReadBudget for Trace {
        fn grant(&mut self, requested: NonZeroUsize) -> Option<NonZeroUsize> {
            Some(requested)
        }
        fn cancelled(&mut self) -> bool {
            self.pause_hash
        }
        fn record(&mut self, bytes: u64) {
            self.bytes += bytes;
        }
    }

    #[test]
    fn budgeted_reads_match_direct_and_honor_pause() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/package/app-sha384.msix");
        let mut file = File::open(&path).unwrap();
        let size = file.metadata().unwrap().len();
        for limit in [size, 0] {
            let mut ctx = IdentityContext::untrusted(0);
            ctx.max_in_memory = limit;
            let expected = identify_open(&path, &mut file, Tiers::ALL, &ctx).unwrap();
            let mut trace = Trace::default();
            let actual =
                identify_open_with_read_budget(&path, &mut file, Tiers::ALL, &ctx, &mut trace)
                    .unwrap();
            assert_eq!(
                (
                    &actual.content_sha256,
                    &actual.hashes,
                    actual.computed_tiers,
                    &actual.kind,
                    &actual.signatures,
                    &actual.package,
                    &actual.errors
                ),
                (
                    &expected.content_sha256,
                    &expected.hashes,
                    expected.computed_tiers,
                    &expected.kind,
                    &expected.signatures,
                    &expected.package,
                    &expected.errors
                )
            );
            if limit == 0 {
                assert!(trace.bytes >= size);
            } else {
                assert_eq!(trace.bytes, size);
                let pkg = actual.package.computed().unwrap();
                assert!(pkg.signed && pkg.signature_valid);
            }
        }
        let mut trace = Trace {
            pause_hash: true,
            ..Trace::default()
        };
        let res = identify_open_with_read_budget(
            &path,
            &mut file,
            Tiers::ALL,
            &IdentityContext::untrusted(0),
            &mut trace,
        );
        assert!(matches!(res, Err(IdentifyError::ReadPaused)));
        assert_eq!(trace.bytes, size);
    }
}
