#![allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]

use super::fixture::{self, Record, Value};
use super::*;
use crate::eventlog::correlate::{CODE_INTEGRITY, Correlator};

const SHA: [u8; 32] = [0xab; 32];

fn pair() -> Vec<Record> {
    fixture::audit_pair(7, 1_764_000_000, SHA, "C:\\Tools\\tool.exe").to_vec()
}

fn read_all(data: &[u8]) -> (Vec<Rendered>, Vec<RecordError>) {
    let (mut ok, mut bad) = (Vec::new(), Vec::new());
    for r in open(data, Limits::DEFAULT).unwrap() {
        match r {
            Ok(r) => ok.push(r),
            Err(e) => bad.push(e),
        }
    }
    (ok, bad)
}

fn unchecked() -> Vec<u8> {
    let mut d = fixture::file(&pair());
    d[HEADER_SIZE + 120] = 0x4;
    d
}

fn systime(parts: [u16; 8]) -> Vec<u8> {
    parts.into_iter().flat_map(u16::to_le_bytes).collect()
}

#[test]
fn crc32_matches_the_ieee_check_value() {
    assert_eq!((crc32(b"123456789"), crc32(b"")), (0xcbf4_3926, 0));
}

#[test]
fn a_written_file_renders_to_the_xml_decode_reads() {
    let (ok, bad) = read_all(&fixture::file(&pair()));
    assert!(bad.is_empty() && ok.len() == 2, "{bad:?}");
    let (audit, r) = (&ok[0], &ok[0].decoded.record);
    assert_eq!(
        (
            audit.record_id,
            audit.decoded.provider.as_str(),
            audit.decoded.computer.as_deref()
        ),
        (7, "X-Windows-CodeIntegrity", Some("host-1.example.test"))
    );
    assert_eq!(
        (r.event_id, r.record_id, r.channel.as_deref()),
        (3076, Some(7), Some("X-Windows-CodeIntegrity/Operational"))
    );
    assert_eq!(
        r.activity_id.unwrap().to_string(),
        "a244370e-44c9-4c06-b551-f6016e563076"
    );
    assert_eq!(r.time_created.to_string(), "2025-11-24T16:00:00.000000Z");
    assert!(
        audit
            .xml
            .contains("SystemTime=\"2025-11-24T16:00:00.0000000Z\"")
    );
    for (k, v) in [
        ("FileName", "C:\\Tools\\tool.exe".to_owned()),
        ("SHA256FlatHash", "AB".repeat(32)),
        ("SHA1Hash", "11".repeat(20)),
        ("Status", "0xc0e90002".into()),
        ("UserWriteable", "false".into()),
        ("System.ProcessID", "4".into()),
        ("System.UserID", "S-1-5-21-1-2-3-1001".into()),
    ] {
        assert_eq!(r.fields[k], v, "{k}");
    }
    let sig = &ok[1].decoded.record;
    assert_eq!(
        (sig.event_id, sig.fields["PublisherTBSHash"].as_str()),
        (3089, "44".repeat(32).as_str())
    );
}

#[test]
fn records_correlate_and_map_like_the_agents() {
    let mut c = Correlator::new(CODE_INTEGRITY, 1_000_000);
    let mut groups: Vec<_> = read_all(&fixture::file(&pair()))
        .0
        .into_iter()
        .flat_map(|r| c.push(r.decoded.record, 0))
        .collect();
    groups.extend(c.flush());
    assert!(groups.len() == 1 && !groups[0].incomplete && groups[0].signatures.len() == 1);
}

#[test]
fn null_values_leave_their_attribute_out() {
    let mut r = pair();
    (r[0].activity, r[0].user_sid) = (None, None);
    let (ok, bad) = read_all(&fixture::file(&r[..1]));
    assert!(bad.is_empty() && !ok[0].xml.contains("ActivityID") && !ok[0].xml.contains("UserID"));
    assert_eq!(ok[0].decoded.record.activity_id, None);
}

#[test]
fn text_is_escaped_and_controls_replaced() {
    let mut r = pair();
    r[0].data
        .push(("Note".into(), Value::Str("a<b>&\"c\u{1}".into())));
    let (ok, bad) = read_all(&fixture::file(&r[..1]));
    assert!(bad.is_empty() && ok[0].decoded.record.fields["Note"] == "a<b>&\"c\u{fffd}");
}

#[test]
fn records_span_chunks() {
    let records: Vec<_> = (0..200)
        .flat_map(|i| fixture::audit_pair(i * 2 + 1, 1_764_000_000, SHA, "C:\\t\\a.exe"))
        .collect();
    let data = fixture::file(&records);
    assert!(open(&data, Limits::DEFAULT).unwrap().chunks() > 1);
    let (ok, bad) = read_all(&data);
    assert!(bad.is_empty() && ok.len() == 400);
}

#[test]
fn the_record_limit_truncates_and_says_so() {
    let data = fixture::file(&pair());
    let mut it = open(
        &data,
        Limits {
            max_records: 1,
            ..Limits::DEFAULT
        },
    )
    .unwrap();
    assert!(it.next().unwrap().is_ok() && it.next().is_none() && it.truncated());
}

#[test]
fn bad_files_are_refused() {
    let good = fixture::file(&pair());
    assert_eq!(
        open(
            &good,
            Limits {
                max_file: 10,
                ..Limits::DEFAULT
            }
        )
        .unwrap_err(),
        FileError::TooLarge(good.len())
    );
    assert_eq!(
        open(b"short", Limits::DEFAULT).unwrap_err(),
        FileError::NotEvtx
    );
    let edit = |op: fn(&mut Vec<u8>)| {
        let mut b = good.clone();
        op(&mut b);
        open(&b, Limits::DEFAULT).unwrap_err()
    };
    assert_eq!(edit(|b| b[0] = b'X'), FileError::NotEvtx);
    assert_eq!(edit(|b| b[38] = 2), FileError::Version(2, 1));
    assert_eq!(edit(|b| b[41] = 0), FileError::NotEvtx);
    assert_eq!(edit(|b| b[100] ^= 1), FileError::HeaderChecksum);
    let mut no_crc = good;
    no_crc[100] ^= 1;
    no_crc[120] = 0x4;
    assert!(open(&no_crc, Limits::DEFAULT).is_ok());
    for e in [
        FileError::TooLarge(1),
        FileError::NotEvtx,
        FileError::Version(1, 0),
        FileError::HeaderChecksum,
    ] {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn damaged_chunks_are_reported_and_skipped() {
    let (good, chunk) = (fixture::file(&pair()), HEADER_SIZE);
    let edit = |op: fn(&mut Vec<u8>, usize)| {
        let mut b = good.clone();
        op(&mut b, chunk);
        read_all(&b)
    };
    let (ok, errs) = edit(|b, c| b[c + CHUNK_HEADER_SIZE + 40] ^= 1);
    assert!(ok.is_empty() && errs == [RecordError::Chunk(0, "records checksum mismatch")]);
    assert_eq!(
        edit(|b, c| b[c + 8] ^= 1).1,
        [RecordError::Chunk(0, "header checksum mismatch")]
    );
    assert_eq!(
        edit(|b, c| b[c] = b'X').1,
        [RecordError::Chunk(0, "no chunk signature")]
    );
    assert!(
        edit(|b, _| b.extend_from_slice(&vec![0; CHUNK_SIZE]))
            .1
            .is_empty()
    );
    assert_eq!(
        edit(|b, _| b.extend_from_slice(&[1, 2, 3])).1,
        [RecordError::Chunk(1, "truncated")]
    );
    assert_eq!(
        edit(|b, c| {
            b[c + 120] = 0x4;
            b[c + 48..c + 52].copy_from_slice(&1_u32.to_le_bytes());
        })
        .1,
        [RecordError::Chunk(0, "bad free-space offset")]
    );
}

#[test]
fn damaged_records_are_reported() {
    let rec = HEADER_SIZE + CHUNK_HEADER_SIZE;
    let edit = |op: fn(&mut Vec<u8>, usize)| {
        let mut b = unchecked();
        op(&mut b, rec);
        read_all(&b)
    };
    assert_eq!(
        edit(|b, r| b[r] = 0).1,
        [RecordError::Layout(0, "no record signature")]
    );
    assert_eq!(
        edit(|b, r| b[r + 4..r + 8].copy_from_slice(&10_u32.to_le_bytes())).1,
        [RecordError::Layout(0, "bad size")]
    );
    assert_eq!(
        edit(|b, r| {
            let sz = u32_at(b, r + 4).unwrap() as usize;
            b[r + sz - 4] ^= 1;
        })
        .1,
        [RecordError::Layout(0, "size copy mismatch")]
    );
    let (ok, errs) = edit(|b, r| b[r + 24] = 0x77);
    assert_eq!(ok.len(), 1);
    assert!(matches!(&errs[..], [RecordError::Render(7, m)] if m.contains("unknown token")));
    for e in [
        RecordError::Chunk(0, "x"),
        RecordError::Layout(0, "x"),
        RecordError::Render(1, "x".into()),
        RecordError::Decode(1, decode::DecodeError::NotAnEvent),
    ] {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn the_node_limit_holds() {
    let errs: Vec<_> = open(
        &fixture::file(&pair()),
        Limits {
            max_nodes: 5,
            ..Limits::DEFAULT
        },
    )
    .unwrap()
    .collect();
    assert_eq!(errs.len(), 2);
    for e in &errs {
        assert!(
            matches!(e, Err(RecordError::Render(_, m)) if m.contains("nodes")),
            "{e:?}"
        );
    }
}

#[test]
fn values_render_as_the_os_renders_them() {
    let v = |kind, bytes: &[u8]| render_value(super::Value { kind, bytes, at: 0 }).map_err(|e| e.0);
    for (kind, bytes, want) in [
        (0x03, &[0xff][..], "-1"),
        (0x04, &[7], "7"),
        (0x05, &[0xfe, 0xff], "-2"),
        (0x07, &(-3_i32).to_le_bytes(), "-3"),
        (0x09, &(-4_i64).to_le_bytes(), "-4"),
        (0x0d, &5_u32.to_le_bytes(), "5"),
        (0x0d, &1_u32.to_le_bytes(), "true"),
        (0x02, b"ansi\0\0", "ansi"),
        (0x10, &0x10_u32.to_le_bytes(), "0x10"),
        (0x10, &0x10_u64.to_le_bytes(), "0x10"),
        (0x15, &0xab_u64.to_le_bytes(), "0xab"),
    ] {
        assert_eq!(v(kind, bytes).unwrap(), want);
    }
    let mut st = systime([2026, 11, 0, 24, 3, 15, 22, 123]);
    assert_eq!(v(0x12, &st).unwrap(), "2026-11-24T03:15:22.123Z");
    st[2] = 13;
    assert!(v(0x12, &st).is_err());
    assert!(v(0x08, &[1, 2]).unwrap_err().contains("bytes"));
    assert!(v(0x81, &[0, 0]).unwrap_err().contains("not read"));
    assert!(v(0x13, &[1, 9, 0]).is_err() && v(0x11, &u64::MAX.to_le_bytes()).is_err());
}

#[test]
fn zero_padding_up_to_the_free_offset_is_not_damage() {
    let (mut d, chunk) = (fixture::file(&pair()), HEADER_SIZE);
    d[chunk + 48..chunk + 52].copy_from_slice(&(CHUNK_SIZE as u32).to_le_bytes());
    let data_crc = crc32(&d[chunk + CHUNK_HEADER_SIZE..chunk + CHUNK_SIZE]);
    d[chunk + 52..chunk + 56].copy_from_slice(&data_crc.to_le_bytes());
    let mut c = Crc32::new();
    c.update(&d[chunk..chunk + 120]);
    c.update(&d[chunk + 128..chunk + CHUNK_HEADER_SIZE]);
    d[chunk + 124..chunk + 128].copy_from_slice(&c.finish().to_le_bytes());
    let (ok, bad) = read_all(&d);
    assert!(bad.is_empty() && ok.len() == 2);

    let end = HEADER_SIZE + CHUNK_HEADER_SIZE;
    let size = u32_at(&d, end + 4).unwrap() as usize;
    let size2 = u32_at(&d, end + size + 4).unwrap() as usize;
    d[chunk + 120] = 0x4;
    d[end + size + size2 + 10] = 1;
    assert_eq!(
        read_all(&d).1,
        [RecordError::Layout(0, "no record signature")]
    );
}

#[test]
fn a_cut_short_record_header_is_reported() {
    let (mut d, chunk, end) = (unchecked(), HEADER_SIZE, HEADER_SIZE + CHUNK_HEADER_SIZE);
    let size = u32_at(&d, end + 4).unwrap() as usize;
    let size2 = u32_at(&d, end + size + 4).unwrap() as usize;
    d[chunk + 48..chunk + 52]
        .copy_from_slice(&((CHUNK_HEADER_SIZE + size + size2 + 10) as u32).to_le_bytes());
    d[end + size + size2] = 0x2a;
    let (ok, bad) = read_all(&d);
    assert_eq!(
        (ok.len(), bad),
        (
            2,
            vec![RecordError::Layout(0, "a record header is cut short")]
        )
    );
}

#[test]
fn null_data_is_left_out_and_guids_keep_their_order() {
    let mut r = pair();
    r[0].data.push(("Note".into(), Value::Null));
    r[0].data.push((
        "Id".into(),
        Value::Guid(fixture::guid_bytes("00112233-4455-6677-8899-aabbccddeeff")),
    ));
    let (ok, bad) = read_all(&fixture::file(&r[..1]));
    let f = &ok[0].decoded.record.fields;
    assert!(
        bad.is_empty()
            && !f.contains_key("Note")
            && f["Id"] == "{00112233-4455-6677-8899-AABBCCDDEEFF}"
    );
}

#[test]
fn empty_fixed_width_values_fail_and_ansi_must_be_ascii() {
    let v = |kind, bytes: &[u8]| render_value(super::Value { kind, bytes, at: 0 }).map_err(|e| e.0);
    assert!(v(0x08, &[]).is_err() && v(0x02, &[0xe9]).unwrap_err().contains("ASCII"));
    assert!(v(0x12, &systime([2026, 11, 0, 24, 3, 15, 22, 1000])).is_err());
}

#[test]
fn xml_keeps_what_xml_allows() {
    let mut out = String::new();
    push_escaped(&mut out, "a\u{85}b\u{1}\t\u{fffe}", false);
    assert_eq!(out, "a\u{85}b\u{fffd}\t\u{fffd}");
}

#[test]
fn attribute_text_is_charged_to_the_budget() {
    let mut r = Renderer::new(&[], 10);
    let mut stack = vec![Open {
        element: Element::default(),
        dependency: None,
        started: false,
        attr: Some(("a".into(), String::new(), true)),
    }];
    let piece = "x".repeat(60_000);
    let (i, why) = (0..100)
        .find_map(|i| {
            r.text(&mut stack, piece.clone(), false)
                .err()
                .map(|e| (i, e.0))
        })
        .expect("budget must stop it");
    assert!(
        why.contains("bytes") && i * 60_000 * 6 <= decode::MAX_XML + 60_000 * 6 && r.nodes == 0
    );
}

#[test]
fn binxml_template_amplification_is_stopped_by_token_budget() {
    // Craft a BinXML chunk where one template body repeats substitution 0
    // (`0x0d 0x00 0x00 0x21`) 64 times with zero element tokens, and nested
    // template instances expand 64^3 = 262,144 tokens with `nodes == 0`.
    let mut chunk = vec![0_u8; 4096];

    // Template definition at offset 64: 24-byte header + 64 * 4-byte `0x0d` body + `0x00`.
    let def_off = 64_usize;
    let fanout = 64_usize;
    let body_len = fanout * 4 + 1;
    chunk[def_off + 20..def_off + 24].copy_from_slice(&(body_len as u32).to_le_bytes());
    let mut p = def_off + 24;
    for _ in 0..fanout {
        chunk[p..p + 4].copy_from_slice(&[0x0d, 0x00, 0x00, BINXML]);
        p += 4;
    }
    chunk[p] = 0x00;

    // Helper: write a template instance referencing `def_off` with 1 BINXML value payload.
    let write_inst = |buf: &mut [u8], at: usize, payload: &[u8]| -> usize {
        let mut q = at;
        buf[q] = 0x0c; // template instance
        buf[q + 1] = 0x01; // version
        q += 2;
        buf[q..q + 4].copy_from_slice(&1_u32.to_le_bytes()); // template id
        q += 4;
        buf[q..q + 4].copy_from_slice(&(def_off as u32).to_le_bytes());
        q += 4;
        buf[q..q + 4].copy_from_slice(&1_u32.to_le_bytes()); // 1 value
        q += 4;
        buf[q..q + 2].copy_from_slice(&(payload.len() as u16).to_le_bytes());
        buf[q + 2] = BINXML;
        buf[q + 3] = 0x00;
        q += 4;
        buf[q..q + payload.len()].copy_from_slice(payload);
        q += payload.len();
        buf[q] = 0x00; // EOF
        q + 1
    };

    // Level 2 (leaf): single empty EOF fragment (1 byte).
    let leaf = [0x00_u8];
    let mut lvl1 = [0_u8; 64];
    let lvl1_len = write_inst(&mut lvl1, 0, &leaf);
    let mut lvl2 = [0_u8; 128];
    let lvl2_len = write_inst(&mut lvl2, 0, &lvl1[..lvl1_len]);
    let root_off = 512_usize;
    let root_end = write_inst(&mut chunk, root_off, &lvl2[..lvl2_len]);

    let mut r = Renderer::new(&chunk, 100);
    let err = r
        .stream(root_off, root_end, None, 0)
        .expect_err("BinXML amplification must hit token budget");
    assert!(
        err.0.contains("BinXML tokens"),
        "expected token budget error, got: {}",
        err.0
    );
    assert_eq!(r.nodes, 0);
}
