//! Bounded head and targeted-read source for file classification.

#![forbid(unsafe_code)]

use std::io::{self, Read, Seek, SeekFrom};

/// Bytes read upfront from the start of every file (64 KiB).
pub const HEAD_LEN: usize = 64 * 1024;
/// Maximum total bytes read via targeted reads outside the head (4 MiB + 256 KiB).
pub const MAX_TARGETED_READ: usize = 4 * 1024 * 1024 + 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadError {
    Io(io::ErrorKind),
    Budget,
}

impl From<io::Error> for ReadError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.kind())
    }
}

pub(super) struct Source<'r, R: ?Sized> {
    reader: &'r mut R,
    len: u64,
    head: Vec<u8>,
    head_short: bool,
    budget: usize,
}

impl<'r, R: Read + Seek + ?Sized> Source<'r, R> {
    pub(super) fn open(reader: &'r mut R) -> Result<Self, ReadError> {
        let len = reader.seek(SeekFrom::End(0))?;
        reader.seek(SeekFrom::Start(0))?;
        let want = usize::try_from(len).map_or(HEAD_LEN, |l| l.min(HEAD_LEN));
        let mut head = vec![0_u8; want];
        let got = read_full(reader, &mut head)?;
        let head_short = got < want;
        head.truncate(got);
        Ok(Self {
            reader,
            len,
            head,
            head_short,
            budget: MAX_TARGETED_READ,
        })
    }

    pub(super) const fn head_short(&self) -> bool {
        self.head_short
    }

    pub(super) const fn len(&self) -> u64 {
        self.len
    }

    pub(super) fn head(&self) -> &[u8] {
        &self.head
    }

    pub(super) fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, ReadError> {
        let available = self.len.saturating_sub(offset);
        let len = usize::try_from(available).map_or(len, |a| a.min(len));
        if len == 0 {
            return Ok(Vec::new());
        }
        if let Some(cached) = usize::try_from(offset)
            .ok()
            .and_then(|start| self.head.get(start..start.checked_add(len)?))
        {
            return Ok(cached.to_vec());
        }
        self.budget = self.budget.checked_sub(len).ok_or(ReadError::Budget)?;
        self.reader.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0_u8; len];
        if read_full(self.reader, &mut buf)? < len {
            return Err(ReadError::Io(io::ErrorKind::UnexpectedEof));
        }
        Ok(buf)
    }
}

fn read_full<R: Read + ?Sized>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while let Some(rest) = buf.get_mut(filled..) {
        if rest.is_empty() {
            break;
        }
        match reader.read(rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn head_clamping_and_budget() {
        let data: Vec<u8> = (0..HEAD_LEN + 10).map(|i| (i % 251) as u8).collect();
        let mut cursor = Cursor::new(data.clone());
        let mut src = Source::open(&mut cursor).unwrap();
        assert_eq!(src.len(), data.len() as u64);
        assert_eq!(src.head(), &data[..HEAD_LEN]);
        assert_eq!(src.read_at(4, 4).unwrap(), &data[4..8]);
        assert_eq!(src.budget, MAX_TARGETED_READ);
        assert_eq!(
            src.read_at(HEAD_LEN as u64 + 5, 100).unwrap(),
            &data[HEAD_LEN + 5..]
        );
        assert_eq!(src.budget, MAX_TARGETED_READ - 5);
        assert!(src.read_at(u64::MAX, 10).unwrap().is_empty());
        assert_eq!(src.budget, MAX_TARGETED_READ - 5);

        let mut big = Cursor::new(vec![0_u8; HEAD_LEN + MAX_TARGETED_READ + 10]);
        let mut src = Source::open(&mut big).unwrap();
        assert!(src.read_at(HEAD_LEN as u64, MAX_TARGETED_READ).is_ok());
        assert_eq!(src.read_at(HEAD_LEN as u64, 1), Err(ReadError::Budget));
    }

    #[test]
    fn short_reads_are_retried() {
        struct Trickle(Cursor<Vec<u8>>, bool);
        impl Read for Trickle {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.1 = !self.1;
                if self.1 {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let n = buf.len().min(1);
                self.0.read(&mut buf[..n])
            }
        }
        impl Seek for Trickle {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                self.0.seek(pos)
            }
        }
        let mut t = Trickle(Cursor::new(b"hello".to_vec()), false);
        assert_eq!(Source::open(&mut t).unwrap().head(), b"hello");
    }
}
