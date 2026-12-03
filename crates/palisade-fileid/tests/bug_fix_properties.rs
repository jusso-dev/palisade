//! Property tests turning every historical `palisade-fileid` bug fix and Z3
//! counterexample into a permanent regression guard.

#![allow(missing_docs)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Seek, SeekFrom, Write};

use palisade_fileid::authenticode::{RevocationSet, SignerIssue, TrustConfig, ValidityPolicy};
use palisade_fileid::fsctx::{
    Ace, AdminSids, BusType, DriveType, EvaluationOptions, FsType, KnownFolders, ObjectKind,
    PathVariable, SecurityDescriptor, Sid, VolumeInfo, WriteRights, evaluate as evaluate_acl,
    normalize_win32, path_variables_matched,
};
use palisade_fileid::hash::{AlgorithmSet, HashOptions};
use palisade_fileid::identity::{IdentityContext, ProtectedList, Tier, Tiers, identify_open};
use palisade_fileid::installer::action_scheduled_before;
use palisade_fileid::package::parse_package;
use palisade_fileid::pe::compute_checksum;
use proptest::prelude::*;

/// Slow, dead-simple reference PE checksum matching Windows `CheckSumMappedFile`.
fn reference_pe_checksum(data: &[u8], checksum_offset: usize) -> u32 {
    let mut sum: u32 = 0;
    let end = checksum_offset.saturating_add(4);
    let mut i = 0usize;
    while i < data.len() {
        let b0 = if i >= checksum_offset && i < end {
            0
        } else {
            data[i]
        };
        let b1 = if i + 1 >= data.len() || (i + 1 >= checksum_offset && i + 1 < end) {
            0
        } else {
            data[i + 1]
        };
        let word = u32::from(u16::from_le_bytes([b0, b1]));
        sum = sum.wrapping_add(word);
        sum = (sum & 0xffff) + (sum >> 16);
        i += 2;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    sum.wrapping_add(u32::try_from(data.len()).unwrap_or(u32::MAX))
}

proptest! {
    /// F1 (850d7430b): `SignerIssue` ordering guarantees `RevokedChain` strictly
    /// dominates `ExpiredLeaf`, and `.max()` composition is associative & commutative.
    #[test]
    fn prop_f1_signer_issue_lattice_order(
        a in prop::option::of(prop_oneof![Just(SignerIssue::ExpiredLeaf), Just(SignerIssue::RevokedChain)]),
        b in prop::option::of(prop_oneof![Just(SignerIssue::ExpiredLeaf), Just(SignerIssue::RevokedChain)]),
        c in prop::option::of(prop_oneof![Just(SignerIssue::ExpiredLeaf), Just(SignerIssue::RevokedChain)]),
    ) {
        prop_assert!(SignerIssue::RevokedChain > SignerIssue::ExpiredLeaf);
        prop_assert_eq!(a.max(b), b.max(a));
        prop_assert_eq!(a.max(b).max(c), a.max(b.max(c)));
        if a == Some(SignerIssue::RevokedChain) || b == Some(SignerIssue::RevokedChain) {
            prop_assert_eq!(a.max(b), Some(SignerIssue::RevokedChain));
        }
    }

    /// F2 (4fe3462cd): `action_scheduled_before` never panics on arbitrary bytes
    /// and fails closed (`false`) on malformed inputs.
    #[test]
    fn prop_f2_msi_action_scheduled_before_fails_closed(
        data in prop::collection::vec(any::<u8>(), 0..1024),
        action in "[A-Za-z0-9_]{1,16}",
        cond in "[A-Za-z0-9_ =]{0,16}",
        before in "[A-Za-z0-9_]{1,16}",
    ) {
        prop_assert!(!action_scheduled_before(&data, &action, &cond, &before));
    }

    /// F5 (33156b541 / 8d5769185): `path_variables_matched` tags Optical AND
    /// Removable drives with `%REMOVABLE%`, hotplug drives with `%HOT%`, and
    /// network drives with `%NETWORK%`.
    #[test]
    fn prop_f5_path_variables_optical_removable_hot_network(
        drive_idx in 0usize..6,
        hotplug in prop::option::of(any::<bool>()),
    ) {
        let drive_type = match drive_idx {
            0 => DriveType::Fixed,
            1 => DriveType::Removable,
            2 => DriveType::CdRom,
            3 => DriveType::Network,
            4 => DriveType::RamDisk,
            _ => DriveType::Unknown,
        };
        let vol = VolumeInfo {
            serial: None,
            fs_type: Some(FsType::Ntfs),
            drive_type: Some(drive_type),
            bus_type: Some(BusType::Unknown(0)),
            is_hotplug: hotplug,
            is_os_volume: Some(false),
            supports_usn: Some(false),
        };
        let folders = KnownFolders::default();
        let path = normalize_win32("D:\\app.exe").unwrap();
        let vars = path_variables_matched(&path, &folders, Some(&vol)).unwrap();
        let want_removable = matches!(drive_type, DriveType::Removable | DriveType::CdRom)
            || (drive_type == DriveType::Fixed && hotplug == Some(true));
        prop_assert_eq!(vars.contains(&PathVariable::Removable), want_removable);
        prop_assert_eq!(vars.contains(&PathVariable::Hot), hotplug == Some(true));
        prop_assert_eq!(vars.contains(&PathVariable::Network), drive_type == DriveType::Network);
    }

    /// F9 (1a043602d / 2aa8f44d4): Multi-byte UTF-8 characters after `=` in XML
    /// declarations inside packages never trigger a UTF-8 char-boundary panic.
    #[test]
    fn prop_f9_package_xml_multibyte_utf8_no_panic(
        raw in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        let _ = parse_package(&raw);
    }

    /// F11 (e6c289070): `pe::compute_checksum` agrees bit-for-bit with the simple
    /// reference implementation across arbitrary lengths/offsets and is invariant
    /// to mutating bytes inside `[offset, offset+4)`.
    #[test]
    fn prop_f11_pe_compute_checksum_matches_reference(
        mut data in prop::collection::vec(any::<u8>(), 0..2048),
        offset_raw in 0usize..2100,
        mutation in any::<[u8; 4]>(),
    ) {
        let offset = offset_raw.min(data.len().saturating_add(8));
        let got = compute_checksum(&data, offset);
        if let Some(got_val) = got {
            let expected = reference_pe_checksum(&data, offset);
            prop_assert_eq!(got_val, expected);
        }
        for (k, &b) in mutation.iter().enumerate() {
            if let Some(slot) = data.get_mut(offset.saturating_add(k)) {
                *slot = b;
            }
        }
        prop_assert_eq!(compute_checksum(&data, offset), got);
    }

    /// F12 (bd9fe091d): `ObjectWritability::merge_os_check` is a monotonic union
    /// (never clears writable status) and ignores `DELETE_CHILD` on files.
    #[test]
    fn prop_f12_merge_os_check_monotonic_and_file_delete_child(
        is_dir in any::<bool>(),
        portable_write in any::<bool>(),
        os_bits in prop::option::of(any::<u32>()),
    ) {
        let kind = if is_dir { ObjectKind::Directory } else { ObjectKind::File };
        let users_sid: Sid = "S-1-5-32-545".parse().unwrap();
        let admins_sid: Sid = "S-1-5-32-544".parse().unwrap();
        let aces = if portable_write {
            vec![Ace::allow(users_sid, 0x0000_0002)]
        } else {
            vec![Ace::allow(admins_sid, 0x001f_01ff)]
        };
        let sd = SecurityDescriptor {
            control: 0,
            owner: Some(admins_sid),
            group: None,
            dacl: Some(aces),
        };
        let opts = EvaluationOptions {
            admins: AdminSids::default(),
            ..EvaluationOptions::default()
        };
        let mut w = evaluate_acl(&sd, kind, &opts);
        let before_writable = w.user_writable();
        let os_rights = os_bits.map(WriteRights::from_mask);
        w.merge_os_check(os_rights);
        if before_writable {
            prop_assert!(w.user_writable(), "merge_os_check must never clear user_writable");
        }
        if !is_dir && !before_writable && os_rights == Some(WriteRights::DELETE_CHILD) {
            prop_assert!(!w.user_writable(), "DELETE_CHILD alone must not mark a File writable");
        }
    }

    /// F13 (2cb408817): `identify_open` rewinds caller-owned file handles so
    /// arbitrary initial seek positions produce the exact same `content_sha256`.
    #[test]
    fn prop_f13_identify_open_seek_offset_invariance(
        payload in prop::collection::vec(any::<u8>(), 1..1024),
        seek_frac in 0usize..=10,
    ) {
        let dir = std::env::temp_dir().join(format!(
            "palisade_prop_f13_{}_{}",
            std::process::id(),
            payload.len()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("sample.bin");
        {
            let mut f = std::fs::File::create(&path).unwrap();
            f.write_all(&payload).unwrap();
        }
        let trust = TrustConfig::default();
        let rev = RevocationSet::default();
        let val = ValidityPolicy::default();
        let prot = ProtectedList::default();
        let ctx = IdentityContext {
            code_trust: &trust,
            tsa_trust: &trust,
            catalogs: None,
            revocation: &rev,
            validity: &val,
            now: 1_700_000_000,
            clock_floor: None,
            protected: &prot,
            known_folders: None,
            flat_algorithms: AlgorithmSet::SHA256,
            hash_options: HashOptions::default(),
            max_in_memory: 1024 * 1024,
            content_rules: None,
            admin_sids: None,
        };
        let tiers = Tiers::from(Tier::Hash);
        let mut f0 = std::fs::File::open(&path).unwrap();
        let id0 = identify_open(&path, &mut f0, tiers, &ctx).unwrap();

        let mut f1 = std::fs::File::open(&path).unwrap();
        let off = (payload.len() * seek_frac) / 10;
        f1.seek(SeekFrom::Start(off as u64)).unwrap();
        let id1 = identify_open(&path, &mut f1, tiers, &ctx).unwrap();

        let _ = std::fs::remove_file(&path);
        prop_assert_eq!(id0.content_sha256, id1.content_sha256);
    }
}
