//! Flat-hash known-answer tests and streaming behaviour.

#![allow(clippy::cast_possible_truncation, clippy::unwrap_used)]

use std::io::{self, Read};

use palisade_fileid::hash::{
    AlgorithmSet, Digest, DigestError, HashAlgorithm, HashError, HashOptions, HashStatus,
    MIN_BUFFER_SIZE, MultiHasher, hash_bytes, hash_file, hash_reader,
};

/// FIPS 180-4 / RFC 1321 example messages and digests in `HashAlgorithm::ALL` order.
const VECTORS: &[(&[u8], [&str; 5])] = &[
    (
        b"",
        [
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "d41d8cd98f00b204e9800998ecf8427e",
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        ],
    ),
    (
        b"abc",
        [
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "a9993e364706816aba3e25717850c26c9cd0d89d",
            "900150983cd24fb0d6963f7d28e17f72",
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ],
    ),
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        [
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            "8215ef0796a20bcaaae116d3876c664a",
            "3391fdddfc8dc7393707a65b1b4709397cf8b1d162af05abfe8f450de5f36bc6b0455a8520bc4e6f5fe95b1fe3c8452b",
            "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c33596fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445",
        ],
    ),
];

#[test]
fn known_answers_algorithms_and_chunking() {
    use HashAlgorithm::{Md5, Sha1, Sha256, Sha512};
    for (message, expected) in VECTORS {
        let hashes = hash_bytes(message, AlgorithmSet::ALL);
        assert_eq!(
            (hashes.digests.len(), hashes.size),
            (5, message.len() as u64)
        );
        for (alg, hex) in HashAlgorithm::ALL.iter().zip(expected) {
            let d = hashes.get(*alg).unwrap();
            assert_eq!(
                (d.to_string().as_str(), d.as_bytes().len()),
                (*hex, alg.digest_len()),
                "{alg} of {message:?}"
            );
        }
    }
    assert_eq!(
        hash_bytes(&vec![b'a'; 1_000_000], AlgorithmSet::SHA256)
            .get(Sha256)
            .unwrap()
            .to_string(),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );

    let empty = hash_bytes(b"", AlgorithmSet::DEFAULT);
    assert_eq!((empty.empty, empty.size, empty.digests.len()), (true, 0, 3));
    assert!(!hash_bytes(b"x", AlgorithmSet::DEFAULT).empty);

    let subset = hash_bytes(b"abc", AlgorithmSet::SHA256 | AlgorithmSet::SHA512);
    assert!(
        subset.digests.len() == 2
            && subset.get(Sha256).is_some()
            && subset.get(Sha512).is_some()
            && subset.get(Md5).is_none()
    );
    let algs: Vec<_> = hash_bytes(b"abc", AlgorithmSet::default())
        .digests
        .iter()
        .map(Digest::algorithm)
        .collect();
    assert_eq!(algs, [Sha256, Sha1, Md5]);

    let data: Vec<u8> = (0..10_000_u32).map(|i| (i * 7 + 3) as u8).collect();
    let whole = hash_bytes(&data, AlgorithmSet::ALL);
    for chunk in [1, 3, 63, 64, 65, 127, 128, 129, 4096] {
        let mut hasher = MultiHasher::new(AlgorithmSet::ALL);
        for part in data.chunks(chunk) {
            hasher.update(part);
        }
        assert_eq!(
            (hasher.bytes_hashed(), &hasher.finalize()),
            (data.len() as u64, &whole),
            "chunk size {chunk}"
        );
    }
}

#[test]
fn streaming_readers_and_limits() {
    struct Trickle<'a> {
        data: &'a [u8],
        step: usize,
        interrupt: bool,
    }
    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.interrupt = !self.interrupt;
            if !self.interrupt {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let n = self.step.min(buf.len()).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }
    let data = vec![0x5a_u8; 300_000];
    let status = hash_reader(
        Trickle {
            data: &data,
            step: 10_000,
            interrupt: true,
        },
        &HashOptions::default(),
    )
    .unwrap();
    assert_eq!(
        status,
        HashStatus::Complete(hash_bytes(&data, AlgorithmSet::DEFAULT))
    );

    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("disk on fire"))
        }
    }
    assert!(
        hash_reader(Broken, &HashOptions::default())
            .unwrap_err()
            .to_string()
            .contains("disk on fire")
    );

    let data = vec![1_u8; MIN_BUFFER_SIZE * 3];
    let limit = (MIN_BUFFER_SIZE * 2) as u64;
    let options = HashOptions {
        buffer_size: MIN_BUFFER_SIZE,
        max_hash_size: limit,
        ..HashOptions::default()
    };
    assert_eq!(
        hash_reader(&data[..], &options).unwrap(),
        HashStatus::TooLarge { limit }
    );
    assert!(matches!(
        hash_reader(
            &data[..],
            &HashOptions {
                max_hash_size: u64::MAX,
                ..options
            }
        )
        .unwrap(),
        HashStatus::Complete(_)
    ));
    assert!(
        matches!(hash_reader(&data[..MIN_BUFFER_SIZE * 2], &options).unwrap(), HashStatus::Complete(h) if h.size == limit)
    );
}

#[test]
fn hashes_a_file_on_disk() {
    let dir = std::env::temp_dir().join(format!("palisade-fileid-hash-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sample.bin");
    let data: Vec<u8> = (0..(3 * MIN_BUFFER_SIZE + 17))
        .map(|i| (i % 251) as u8)
        .collect();
    std::fs::write(&path, &data).unwrap();
    let options = HashOptions {
        algorithms: AlgorithmSet::ALL,
        buffer_size: MIN_BUFFER_SIZE,
        ..HashOptions::default()
    };
    assert_eq!(
        hash_file(&path, &options).unwrap(),
        HashStatus::Complete(hash_bytes(&data, AlgorithmSet::ALL))
    );
    assert_eq!(
        hash_file(
            &path,
            &HashOptions {
                max_hash_size: 100,
                ..options
            }
        )
        .unwrap(),
        HashStatus::TooLarge { limit: 100 }
    );
    assert!(matches!(
        hash_file(&dir, &options),
        Err(HashError::NotAFile)
    ));
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(hash_file(&path, &options).is_err());
}

#[test]
fn digest_display_and_parse() {
    use DigestError::{InvalidHex, WrongHexLength, WrongLength};
    use HashAlgorithm::{Md5, Sha1, Sha256};
    let hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let d = Digest::parse(Sha256, hex).unwrap();
    assert_eq!(
        (d.to_string(), format!("{d:?}")),
        (hex.to_owned(), format!("sha256:{hex}"))
    );
    for text in [
        hex.to_uppercase(),
        format!("0x{hex}"),
        format!("0X{}", hex.to_uppercase()),
    ] {
        assert_eq!(Digest::parse(Sha256, &text).unwrap(), d);
    }
    assert_eq!(Digest::new(Sha256, d.as_bytes()).unwrap(), d);

    let md5 = "900150983cd24fb0d6963f7d28e17f72";
    let (mut bad_g, newline, spaced) = (
        md5.to_owned(),
        format!("{md5}\n"),
        format!(" {}", &md5[1..]),
    );
    bad_g.replace_range(5..6, "g");
    for (alg, input, expected) in [
        (
            Md5,
            &md5[..30],
            WrongHexLength {
                alg: Md5,
                expected: 32,
                actual: 30,
            },
        ),
        (
            Sha256,
            md5,
            WrongHexLength {
                alg: Sha256,
                expected: 64,
                actual: 32,
            },
        ),
        (
            Md5,
            newline.as_str(),
            WrongHexLength {
                alg: Md5,
                expected: 32,
                actual: 33,
            },
        ),
        (Md5, bad_g.as_str(), InvalidHex { index: 5 }),
        (Md5, spaced.as_str(), InvalidHex { index: 0 }),
    ] {
        assert_eq!(Digest::parse(alg, input), Err(expected));
    }
    assert_eq!(
        Digest::parse(Md5, &newline).unwrap_err().to_string(),
        "md5 digest must be 32 hex digits, got 33 characters"
    );
    assert_eq!(
        Digest::new(Md5, &[0; 15]),
        Err(WrongLength {
            alg: Md5,
            expected: 16,
            actual: 15
        })
    );
    assert!(
        Digest::parse(Md5, &format!("é{}", &md5[2..])).is_err()
            && Digest::parse(Md5, "0x").is_err()
    );
    assert!(
        Digest::new(Sha1, &[0; 19]).is_err() && !InvalidHex { index: 1 }.to_string().is_empty()
    );
}

#[cfg(unix)]
#[test]
fn fifo_is_refused_without_blocking() {
    let dir = std::env::temp_dir().join(format!("palisade-fileid-fifo-{}", std::process::id()));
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
    std::thread::spawn(move || {
        let _ = tx.send(hash_file(&fifo, &HashOptions::default()));
    });
    let result = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("hash_file blocked on a FIFO");
    assert!(matches!(result, Err(HashError::NotAFile)));
    std::fs::remove_dir_all(&dir).unwrap();
}
