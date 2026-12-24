//! Property tests turning every historical `palisade-proto` bug fix into a
//! permanent regression guard.

#![allow(missing_docs)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use palisade_core::Uuid7;
use palisade_proto::comms::health::privacy::health_redactor;
use palisade_proto::eventlog::correlate::{Correlator, Pairing};
use palisade_proto::events::{Guid, Hex, HostId, TenantId, Timestamp};
use palisade_proto::mapping::Record;
use palisade_proto::pki::key::{KeyPurpose, KeyStatus, SignatureAlgorithm};
use palisade_proto::pki::signer::{Signer, SoftwareSigner};
use palisade_proto::pki::time::Validity;
use palisade_proto::pki::trust_set::{TrustSet, TrustedKey};
use palisade_proto::pki::unlock::recovery::{
    RecoveryRelease, RecoveryScope, sign as sign_recovery, verify_grant,
};
use palisade_proto::pki::unlock::{Claims, Operations};
use palisade_proto::support_bundle::{
    SupportPublicKey, SupportSecretKey, ZipEntry, open_zip_with_secret_key, public_key_envelope,
    seal_entries_for_public_key,
};
use palisade_proto::update::{AgentVersion, Arch};
use proptest::prelude::*;

fn make_record(event_id: u32, activity: Option<Guid>, fields: Vec<(&str, &str)>) -> Record {
    Record {
        event_id,
        time_created: Timestamp::from_unix_micros(1_700_000_000_000_000).unwrap(),
        record_id: Some(1),
        channel: Some("CodeIntegrity/Operational".to_owned()),
        activity_id: activity,
        fields: fields
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect::<BTreeMap<_, _>>(),
    }
}

fn uuid7(seed: u8) -> Uuid7 {
    let mut b = [seed; 16];
    b[6] = (b[6] & 0x0f) | 0x70;
    b[8] = (b[8] & 0x3f) | 0x80;
    Uuid7::from_bytes(b).unwrap()
}

proptest! {
    /// R1/R2 (db18669a2, 5f8161f05): `eventlog::Correlator` never correlates
    /// all-zero activity GUIDs, ignores duplicate/out-of-range signature indices,
    /// and sorts valid companions by `Signature` index regardless of arrival order.
    #[test]
    fn prop_r1_r2_correlator_zero_guid_dupes_and_ordering(
        count in 1u32..=6,
        reverse in any::<bool>(),
        inject_dupe in any::<bool>(),
        inject_bad_idx in any::<bool>(),
    ) {
        let pairing = Pairing {
            decisions: &[3077],
            preliminary: &[],
            signature: 3089,
            count_field: "TotalSignatureCount",
        };
        let mut c = Correlator::new(pairing, 60);

        let zero = Guid::from_bytes([0; 16]);
        let g0 = c.push(make_record(3077, Some(zero), vec![]), 10);
        prop_assert_eq!(g0.len(), 1);
        prop_assert_eq!(c.pending(), 0);

        let act = Guid::from_bytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
        let _ = c.push(make_record(3077, Some(act), vec![]), 20);
        let count_str = count.to_string();
        if inject_bad_idx {
            let bad = (count + 5).to_string();
            let _ = c.push(
                make_record(3089, Some(act), vec![
                    ("TotalSignatureCount", &count_str),
                    ("Signature", &bad),
                ]),
                21,
            );
        }
        let mut indices: Vec<u32> = (0..count).collect();
        if reverse {
            indices.reverse();
        }
        let mut emitted = Vec::new();
        for &idx in &indices {
            let idx_str = idx.to_string();
            emitted.extend(c.push(
                make_record(3089, Some(act), vec![
                    ("TotalSignatureCount", &count_str),
                    ("Signature", &idx_str),
                ]),
                22,
            ));
            if inject_dupe {
                emitted.extend(c.push(
                    make_record(3089, Some(act), vec![
                        ("TotalSignatureCount", &count_str),
                        ("Signature", &idx_str),
                    ]),
                    22,
                ));
            }
        }
        emitted.extend(c.flush());
        prop_assert_eq!(emitted.len(), 1);
        let sigs = &emitted[0].signatures;
        prop_assert_eq!(sigs.len(), count as usize);
        let got_order: Vec<Option<&str>> = sigs
            .iter()
            .map(|r| r.fields.get("Signature").map(String::as_str))
            .collect();
        let expected_strings: Vec<String> = (0..count).map(|i| i.to_string()).collect();
        let expected_order: Vec<Option<&str>> = expected_strings
            .iter()
            .map(|s| Some(s.as_str()))
            .collect();
        prop_assert_eq!(got_order, expected_order);
    }

    /// R4 (600228361): `health_redactor()` NEVER leaks credentials containing
    /// escaped quotes or clipped/truncated quoted values, while preserving safe
    /// trailers after closing quotes or newlines.
    #[test]
    fn prop_r4_health_redactor_escaped_and_clipped_quotes(
        prefix in prop_oneof![
            Just("password="),
            Just("pwd:"),
            Just("token="),
            Just("secret="),
            Just("api_key="),
            Just("--password "),
        ],
        canary in "CANARY[0-9A-Z]{8}",
        clipped in any::<bool>(),
        escaped_quote in any::<bool>(),
        single_quote in any::<bool>(),
    ) {
        let q = if single_quote { '\'' } else { '"' };
        let body = if escaped_quote {
            format!("head \\{q} {canary} tail")
        } else {
            format!("head {canary} tail")
        };
        let input = if clipped {
            format!("ctx {prefix}{q}{body}\nSAFE_TRAILER")
        } else {
            format!("ctx {prefix}{q}{body}{q} SAFE_TRAILER")
        };
        let redactor = health_redactor().unwrap();
        let out = redactor.redact(&input);
        prop_assert!(!out.contains(&canary), "leaked canary in: {out}");
        prop_assert!(out.contains("SAFE_TRAILER"), "dropped safe trailer in: {out}");
    }

    /// R5 (fe7f75af4): `SupportPublicKey::parse_text` rejects low-order Curve25519
    /// keys, never panics on arbitrary text, and `open_zip_with_secret_key` rejects
    /// any single-byte tamper on a sealed bundle.
    #[test]
    fn prop_r5_support_bundle_key_and_tamper_rejection(
        garbage in ".*",
        raw in prop::collection::vec(any::<u8>(), 0..256),
        payload in prop::collection::vec(any::<u8>(), 1..128),
        flip_idx in 0usize..256,
    ) {
        let _ = SupportPublicKey::parse_text(&garbage);
        let _ = public_key_envelope(&raw);

        for low in [
            [0u8; 32],
            {
                let mut a = [0u8; 32];
                a[0] = 1;
                a
            },
        ] {
            let b64 = format!(
                "palisade-support-v1:{}",
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, low)
            );
            prop_assert!(SupportPublicKey::parse_text(&b64).is_err());
        }

        let sk = SupportSecretKey::generate().unwrap();
        let pk = sk.public_key();
        let pk2 = SupportPublicKey::parse_text(&pk.to_text()).unwrap();
        prop_assert_eq!(pk, pk2);

        let entries = vec![ZipEntry {
            name: "diag.txt".to_owned(),
            data: payload,
        }];
        let mut sealed = seal_entries_for_public_key(&entries, 1_700_000_000, &pk).unwrap();
        prop_assert!(public_key_envelope(&sealed).is_ok());
        let pos = flip_idx % sealed.len();
        sealed[pos] ^= 0x01;
        prop_assert!(open_zip_with_secret_key(&sealed, &sk).is_err());
    }

    /// R6 (ce962c858): `recovery::verify_grant` yields an identical `payload_hash`
    /// across arbitrary Crockford casing/hyphenation/whitespace perturbations and
    /// strictly enforces the half-open `[not_before, expires)` window.
    #[test]
    fn prop_r6_recovery_grant_canonical_payload_hash_and_window(
        not_before in 1_700_000_000i64..1_800_000_000,
        ttl in 60i64..86_400,
        lowercase in any::<bool>(),
        strip_hyphens in any::<bool>(),
    ) {
        let mut signer = SoftwareSigner::new();
        let trust_kid = signer
            .generate(KeyPurpose::TrustSet, SignatureAlgorithm::EcdsaP384Sha384)
            .unwrap();
        let unlock_kid = signer
            .generate(KeyPurpose::UnlockToken, SignatureAlgorithm::Ed25519)
            .unwrap();
        let t_start = Timestamp::from_unix_micros(1_600_000_000_000_000).unwrap();
        let t_end = Timestamp::from_unix_micros(2_000_000_000_000_000).unwrap();
        let validity = Validity::new(t_start, t_end).unwrap();
        let mut ts = TrustSet::new(
            1,
            t_start,
            &[
                SignatureAlgorithm::EcdsaP384Sha384,
                SignatureAlgorithm::Ed25519,
            ],
        )
        .unwrap();
        ts.add_trust_key(
            TrustedKey::new(
                signer.public_key(&trust_kid).unwrap(),
                KeyPurpose::TrustSet,
                SignatureAlgorithm::EcdsaP384Sha384,
                KeyStatus::Active,
                validity,
            )
            .unwrap(),
        )
        .unwrap();
        ts.add_unlock_key(
            TrustedKey::new(
                signer.public_key(&unlock_kid).unwrap(),
                KeyPurpose::UnlockToken,
                SignatureAlgorithm::Ed25519,
                KeyStatus::Active,
                validity,
            )
            .unwrap(),
        )
        .unwrap();
        let tenant = TenantId(uuid7(1));
        let device = HostId(uuid7(2));
        let tx = uuid7(3);
        let scope = RecoveryScope {
            transaction: tx,
            arch: Arch::X86_64,
            source: RecoveryRelease {
                version: AgentVersion::running("2.0.0").unwrap(),
                sha256: Hex::from_bytes([0xaa; 32]),
                sha512: Hex::from_bytes([0xbb; 64]),
            },
            destination: RecoveryRelease {
                version: AgentVersion::running("1.0.0").unwrap(),
                sha256: Hex::from_bytes([0xcc; 32]),
                sha512: Hex::from_bytes([0xdd; 64]),
            },
        };
        let expires = not_before + ttl;
        let nonce = [0x42u8; 16];
        let claims = Claims {
            kid: unlock_kid,
            tenant,
            device,
            ops: Operations::DOWNGRADE,
            single_use: true,
            nonce,
            not_before: Timestamp::from_unix_micros(not_before * 1_000_000).unwrap(),
            expires: Timestamp::from_unix_micros(expires * 1_000_000).unwrap(),
            issuer: uuid7(4),
            reason: "recovery".to_owned(),
            ticket: Some("INC-1".to_owned()),
        };
        let token = sign_recovery(&claims, &scope, &signer).unwrap();

        let mut variant = token.clone();
        if strip_hyphens {
            variant = variant.replace('-', "");
        }
        if lowercase {
            variant = variant.to_ascii_lowercase();
        }
        variant = format!("  {variant}  ");

        let g1 = verify_grant(
            &token,
            &ts,
            tenant,
            device,
            &scope,
            Timestamp::from_unix_micros(not_before * 1_000_000).unwrap(),
        )
        .unwrap();
        let g2 = verify_grant(
            &variant,
            &ts,
            tenant,
            device,
            &scope,
            Timestamp::from_unix_micros((expires - 1) * 1_000_000).unwrap(),
        )
        .unwrap();
        prop_assert_eq!(g1.payload_hash, g2.payload_hash);
        prop_assert_eq!(g1.nonce, nonce);

        prop_assert!(verify_grant(
            &token,
            &ts,
            tenant,
            device,
            &scope,
            Timestamp::from_unix_micros((not_before - 1) * 1_000_000).unwrap(),
        )
        .is_err());
        prop_assert!(verify_grant(
            &token,
            &ts,
            tenant,
            device,
            &scope,
            Timestamp::from_unix_micros(expires * 1_000_000).unwrap(),
        )
        .is_err());
    }
}

#[cfg(feature = "local-ipc")]
proptest! {
    /// R7 (cd695aa01): `local::Request::decode` enforces strict canonical encoding
    /// (every accepted byte slice re-encodes byte-for-byte identically).
    #[test]
    fn prop_r7_local_ipc_canonical_decode(
        raw in prop::collection::vec(any::<u8>(), 0..96),
        extra_byte in any::<u8>(),
    ) {
        use palisade_proto::local::Request;
        if let Ok(req) = Request::decode(&raw) {
            let re = req.encode().unwrap();
            prop_assert_eq!(re, raw);
        }
        let valid = Request::Status;
        let mut enc = valid.encode().unwrap();
        prop_assert_eq!(Request::decode(&enc).unwrap(), valid);
        enc.push(extra_byte);
        prop_assert!(Request::decode(&enc).is_err());
    }
}
