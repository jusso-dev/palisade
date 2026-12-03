//! One-pass hashing: flat hashes, Authenticode digests and page hash tables (#46, #47).

#![allow(clippy::cast_possible_truncation, clippy::unwrap_used)]

mod common;

use std::io::{self, Read};

use common::*;
use palisade_fileid::authenticode::{
    HEADER_PREFIX_LEN, ImageHashOptions, ImageHashStatus, ImageHashes, authenticode_hashes,
    hash_image_file, hash_image_reader,
};
use palisade_fileid::hash::{
    AlgorithmSet, HashAlgorithm, HashError, HashOptions, MIN_BUFFER_SIZE, hash_bytes,
};
use palisade_fileid::pe;
use proptest::prelude::*;

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn big_image() -> Vec<u8> {
    let data = pattern(HEADER_PREFIX_LEN + 3 * MIN_BUFFER_SIZE + 123, 5);
    PeBuilder::default()
        .section(".data", data, IMAGE_SCN_CNT_INITIALIZED_DATA)
        .build()
}

/// Short, uneven reads with an `Interrupted` every third call to exercise retries.
struct Counting<'a> {
    data: &'a [u8],
    at: usize,
    reads: usize,
    step: usize,
}

impl<'a> Counting<'a> {
    fn new(data: &'a [u8], step: usize) -> Self {
        Self {
            data,
            at: 0,
            reads: 0,
            step,
        }
    }
}

impl Read for Counting<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        if self.reads.is_multiple_of(3) {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        let n = buf.len().min(self.step).min(self.data.len() - self.at);
        buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

fn complete(status: ImageHashStatus) -> ImageHashes {
    match status {
        ImageHashStatus::Complete(h) => h,
        other => panic!("{other:?}"),
    }
}

fn expected(data: &[u8], opts: &ImageHashOptions) -> ImageHashes {
    let authenticode = pe::parse(data)
        .ok()
        .map(|info| authenticode_hashes(data, &info, opts.authenticode_extra).unwrap());
    ImageHashes {
        flat: hash_bytes(data, opts.hash.algorithms),
        authenticode,
    }
}

fn options(parallel: bool) -> ImageHashOptions {
    ImageHashOptions {
        hash: HashOptions {
            algorithms: AlgorithmSet::ALL,
            buffer_size: MIN_BUFFER_SIZE,
            ..HashOptions::default()
        },
        authenticode_extra: AlgorithmSet::SHA384,
        parallel,
    }
}

#[test]
fn one_pass_defaults_non_pe_and_non_conformant() {
    let image = big_image();
    for parallel in [false, true] {
        let opts = options(parallel);
        let mut r = Counting::new(&image, 70_001);
        let got = complete(hash_image_reader(&mut r, image.len() as u64, &opts).unwrap());
        assert_eq!(got, expected(&image, &opts), "parallel={parallel}");
        assert_eq!(r.at, image.len());
        let auth = got.authenticode.as_ref().unwrap();
        assert!(auth.page_tables().is_some());
        assert!(auth.page_sha256().is_some() && auth.page_sha1().is_some());
        assert!(auth.get(HashAlgorithm::Sha384).is_some());
        let flat_algs: Vec<_> = got.flat.digests.iter().map(|d| d.algorithm()).collect();
        assert_eq!(flat_algs, HashAlgorithm::ALL);
    }

    // Default options compute SHA-256 + SHA-1 Authenticode digests.
    let small = PeBuilder::default().build();
    let def = ImageHashOptions::default();
    let got = complete(hash_image_reader(&small[..], small.len() as u64, &def).unwrap());
    assert_eq!(got, expected(&small, &def));
    let algs: Vec<_> = got
        .authenticode
        .unwrap()
        .digests
        .iter()
        .map(|d| d.algorithm())
        .collect();
    assert_eq!(algs, [HashAlgorithm::Sha256, HashAlgorithm::Sha1]);

    // Non-PE inputs get flat hashes only.
    for data in [
        &b""[..],
        b"#!/bin/sh\necho hi\n",
        b"MZ",
        &pattern(200_000, 9),
    ] {
        for parallel in [false, true] {
            let got =
                complete(hash_image_reader(data, data.len() as u64, &options(parallel)).unwrap());
            assert!(got.authenticode.is_none());
            assert_eq!(got.flat, hash_bytes(data, AlgorithmSet::ALL));
            assert_eq!(got.flat.empty, data.is_empty());
        }
    }

    // Non-conformant image reports why it has no page table.
    let bad = PeBuilder {
        certificate: Some(vec![0; 16]),
        overlay: vec![1; 8],
        ..PeBuilder::default()
    }
    .build();
    for parallel in [false, true] {
        let opts = options(parallel);
        let got = complete(hash_image_reader(&bad[..], bad.len() as u64, &opts).unwrap());
        assert_eq!(got, expected(&bad, &opts));
        let auth = got.authenticode.unwrap();
        assert!(!auth.status.is_conformant());
        assert!(matches!(auth.page_hashes, Some(Err(_))));
    }
}

#[test]
fn errors_limits_and_disk_files() {
    let image = big_image();
    let small = PeBuilder::default().build();
    for parallel in [false, true] {
        let opts = options(parallel);
        let err = hash_image_reader(&image[..], image.len() as u64 + 1, &opts).unwrap_err();
        assert!(
            matches!(err, HashError::SizeChanged { expected, actual }
            if expected == image.len() as u64 + 1 && actual == image.len() as u64),
            "{err}"
        );
        let err = hash_image_reader(&image[..], image.len() as u64 - 1, &opts).unwrap_err();
        assert!(matches!(err, HashError::SizeChanged { .. }), "{err}");
        let err = hash_image_reader(&small[..], small.len() as u64 + 10, &opts).unwrap_err();
        assert!(matches!(err, HashError::SizeChanged { .. }), "{err}");
    }

    // Size limit checked before any read.
    let mut opts = options(false);
    opts.hash.max_hash_size = image.len() as u64 - 1;
    let mut r = Counting::new(&image, 4096);
    assert_eq!(
        hash_image_reader(&mut r, image.len() as u64, &opts).unwrap(),
        ImageHashStatus::TooLarge {
            limit: image.len() as u64 - 1
        }
    );
    assert_eq!(r.at, 0);

    // Invalid options rejected.
    let mut empty_opts = ImageHashOptions::default();
    empty_opts.hash.algorithms = AlgorithmSet::EMPTY;
    assert!(matches!(
        hash_image_reader(&b""[..], 0, &empty_opts),
        Err(HashError::NoAlgorithms)
    ));

    // Read errors returned immediately or mid-stream after the prefix.
    struct FailAfter<'a>(&'a [u8]);
    impl Read for FailAfter<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() {
                return Err(io::Error::other("disk on fire"));
            }
            let n = buf.len().min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }
    for parallel in [false, true] {
        let opts = options(parallel);
        assert!(matches!(
            hash_image_reader(FailAfter(&[]), 10, &opts),
            Err(HashError::Io(_))
        ));
        let half = &image[..HEADER_PREFIX_LEN + MIN_BUFFER_SIZE];
        assert!(matches!(
            hash_image_reader(FailAfter(half), image.len() as u64, &opts),
            Err(HashError::Io(_))
        ));
    }

    // Disk file + directory error.
    let dir = std::env::temp_dir().join(format!("palisade-image-hash-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("image.exe");
    std::fs::write(&path, &image).unwrap();
    let opts = options(true);
    assert_eq!(
        complete(hash_image_file(&path, &opts).unwrap()),
        expected(&image, &opts)
    );
    assert!(matches!(
        hash_image_file(&dir, &opts),
        Err(HashError::NotAFile | HashError::Io(_))
    ));
    std::fs::remove_dir_all(&dir).unwrap();
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn read_sizes_do_not_matter(
        step in 1_usize..200_000,
        extra in 0_usize..20_000,
        overlay in proptest::collection::vec(any::<u8>(), 0..20),
        parallel in any::<bool>(),
    ) {
        let image = PeBuilder {
            overlay,
            ..PeBuilder::default().section(".data", pattern(extra, 2), IMAGE_SCN_CNT_INITIALIZED_DATA)
        }.build();
        let opts = options(parallel);
        let got = complete(hash_image_reader(Counting::new(&image, step), image.len() as u64, &opts).unwrap());
        prop_assert_eq!(got, expected(&image, &opts));
    }
}
