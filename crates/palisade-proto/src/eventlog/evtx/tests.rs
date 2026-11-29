#![allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]

use super::fixture::{self, Record, Value};
use super::*;
use crate::eventlog::correlate::{CODE_INTEGRITY, Correlator};

const SHA: [u8; 32] = [0xab; 32];

fn pair() -> Vec<Record> {
    fixture::audit_pair(7, 1_764_000_000, SHA, "C:\\Tools\\tool.exe").to_vec()
}

fn read_all(data: &[u8]) -> (Vec<Rendered>, Vec<RecordError>) {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    for r in open(data, Limits::DEFAULT).unwrap() {
        match r {
            Ok(r) => ok.push(r),
            Err(e) => bad.push(e),
        }
    }
    (ok, bad)
}

#[test]
fn crc32_matches_the_ieee_check_value() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    assert_eq!(crc32(b""), 0);
}

#[test]
fn a_written_file_renders_to_the_xml_decode_reads() {
    let (ok, bad) = read_all(&fixture::file(&pair()));
    assert!(bad.is_empty(), "{bad:?}");
    assert_eq!(ok.len(), 2);
    let audit = &ok[0];
    assert_eq!(audit.record_id, 7);
    let r = &audit.decoded.record;
    assert_eq!(audit.decoded.provider, "X-Windows-CodeIntegrity");
    assert_eq!(
        audit.decoded.computer.as_deref(),
        Some("host-1.example.test")
    );
    assert_eq!(r.event_id, 3076);
    assert_eq!(r.record_id, Some(7));
    assert_eq!(
        r.channel.as_deref(),
        Some("X-Windows-CodeIntegrity/Operational")
    );
    assert_eq!(
        r.activity_id.unwrap().to_string(),
        "a244370e-44c9-4c06-b551-f6016e563076"
    );
    assert_eq!(r.time_created.to_string(), "2025-11-24T16:00:00.000000Z");
    assert_eq!(r.fields["FileName"], "C:\\Tools\\tool.exe");
    assert_eq!(r.fields["SHA256FlatHash"], "AB".repeat(32));
    assert_eq!(r.fields["SHA1Hash"], "11".repeat(20));
    assert_eq!(r.fields["Status"], "0xc0e90002");
    assert_eq!(r.fields["UserWriteable"], "false");
    assert_eq!(r.fields["System.ProcessID"], "4");
    assert_eq!(r.fields["System.UserID"], "S-1-5-21-1-2-3-1001");
    assert!(
        audit
            .xml
            .contains("SystemTime=\"2025-11-24T16:00:00.0000000Z\"")
    );
    let sig = &ok[1].decoded.record;
    assert_eq!(sig.event_id, 3089);
    assert_eq!(sig.fields["PublisherTBSHash"], "44".repeat(32));
}

#[test]
fn records_correlate_and_map_like_the_agents() {
    let (ok, _) = read_all(&fixture::file(&pair()));
    let mut c = Correlator::new(CODE_INTEGRITY, 1_000_000);
    let mut groups = Vec::new();
    for r in ok {
        groups.extend(c.push(r.decoded.record, 0));
    }
    groups.extend(c.flush());
    assert_eq!(groups.len(), 1);
    assert!(!groups[0].incomplete);
    assert_eq!(groups[0].signatures.len(), 1);
}

#[test]
fn null_values_leave_their_attribute_out() {
    let mut r = pair();
    r[0].activity = None;
    r[0].user_sid = None;
    let (ok, bad) = read_all(&fixture::file(&r[..1]));
    assert!(bad.is_empty(), "{bad:?}");
    assert!(!ok[0].xml.contains("ActivityID"));
    assert!(!ok[0].xml.contains("UserID"));
    assert_eq!(ok[0].decoded.record.activity_id, None);
}

#[test]
fn text_is_escaped_and_controls_replaced() {
    let mut r = pair();
    r[0].data
        .push(("Note".into(), Value::Str("a<b>&\"c\u{1}".into())));
    let (ok, bad) = read_all(&fixture::file(&r[..1]));
    assert!(bad.is_empty(), "{bad:?}");
    assert_eq!(ok[0].decoded.record.fields["Note"], "a<b>&\"c\u{fffd}");
}

#[test]
fn records_span_chunks() {
    let mut records = Vec::new();
    for i in 0..200 {
        let p = fixture::audit_pair(i * 2 + 1, 1_764_000_000, SHA, "C:\\t\\a.exe");
        records.extend(p);
    }
    let data = fixture::file(&records);
    assert!(open(&data, Limits::DEFAULT).unwrap().chunks() > 1);
    let (ok, bad) = read_all(&data);
    assert!(bad.is_empty(), "{bad:?}");
    assert_eq!(ok.len(), 400);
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
    assert!(it.next().unwrap().is_ok());
    assert!(it.next().is_none());
    assert!(it.truncated());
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
    let mut bad = good.clone();
    bad[0] = b'X';
    assert_eq!(open(&bad, Limits::DEFAULT).unwrap_err(), FileError::NotEvtx);
    let mut bad = good.clone();
    bad[38] = 2;
    assert_eq!(
        open(&bad, Limits::DEFAULT).unwrap_err(),
        FileError::Version(2, 1)
    );
    let mut bad = good.clone();
    bad[41] = 0;
    assert_eq!(open(&bad, Limits::DEFAULT).unwrap_err(), FileError::NotEvtx);
    let mut bad = good.clone();
    bad[100] ^= 1;
    assert_eq!(
        open(&bad, Limits::DEFAULT).unwrap_err(),
        FileError::HeaderChecksum
    );
    // With the no-checksum flag the header CRC is not checked.
    bad[120] = 0x4;
    assert!(open(&bad, Limits::DEFAULT).is_ok());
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
    let good = fixture::file(&pair());
    let chunk = HEADER_SIZE;
    // Records checksum.
    let mut bad = good.clone();
    bad[chunk + CHUNK_HEADER_SIZE + 40] ^= 1;
    let (ok, errs) = read_all(&bad);
    assert!(ok.is_empty());
    assert_eq!(errs, [RecordError::Chunk(0, "records checksum mismatch")]);
    // Header checksum.
    let mut bad = good.clone();
    bad[chunk + 8] ^= 1;
    assert_eq!(
        read_all(&bad).1,
        [RecordError::Chunk(0, "header checksum mismatch")]
    );
    // Signature.
    let mut bad = good.clone();
    bad[chunk] = b'X';
    assert_eq!(
        read_all(&bad).1,
        [RecordError::Chunk(0, "no chunk signature")]
    );
    // An all-zero chunk is unused, not damaged.
    let mut empty = good.clone();
    empty.extend_from_slice(&vec![0; CHUNK_SIZE]);
    assert!(read_all(&empty).1.is_empty());
    // A partial chunk.
    let mut partial = good.clone();
    partial.extend_from_slice(&[1, 2, 3]);
    assert_eq!(read_all(&partial).1, [RecordError::Chunk(1, "truncated")]);
    // A free-space offset out of range.
    let mut bad = good.clone();
    bad[chunk + 120] = 0x4; // no CRCs
    bad[chunk + 48..chunk + 52].copy_from_slice(&1_u32.to_le_bytes());
    assert_eq!(
        read_all(&bad).1,
        [RecordError::Chunk(0, "bad free-space offset")]
    );
}

/// The good file with chunk CRCs off, so record bytes can be edited.
fn unchecked() -> Vec<u8> {
    let mut d = fixture::file(&pair());
    d[HEADER_SIZE + 120] = 0x4;
    d
}

#[test]
fn damaged_records_are_reported() {
    let rec = HEADER_SIZE + CHUNK_HEADER_SIZE;
    let mut bad = unchecked();
    bad[rec] = 0;
    assert_eq!(
        read_all(&bad).1,
        [RecordError::Layout(0, "no record signature")]
    );
    let mut bad = unchecked();
    bad[rec + 4..rec + 8].copy_from_slice(&10_u32.to_le_bytes());
    assert_eq!(read_all(&bad).1, [RecordError::Layout(0, "bad size")]);
    let mut bad = unchecked();
    let size = u32_at(&bad, rec + 4).unwrap() as usize;
    bad[rec + size - 4] ^= 1;
    assert_eq!(
        read_all(&bad).1,
        [RecordError::Layout(0, "size copy mismatch")]
    );
    // An unknown token in the record body.
    let mut bad = unchecked();
    bad[rec + 24] = 0x77;
    let (ok, errs) = read_all(&bad);
    assert_eq!(ok.len(), 1, "the next record is still read");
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
    let data = fixture::file(&pair());
    let errs: Vec<_> = open(
        &data,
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
    assert_eq!(v(0x03, &[0xff]).unwrap(), "-1");
    assert_eq!(v(0x04, &[7]).unwrap(), "7");
    assert_eq!(v(0x05, &[0xfe, 0xff]).unwrap(), "-2");
    assert_eq!(v(0x07, &(-3_i32).to_le_bytes()).unwrap(), "-3");
    assert_eq!(v(0x09, &(-4_i64).to_le_bytes()).unwrap(), "-4");
    assert_eq!(v(0x0d, &5_u32.to_le_bytes()).unwrap(), "5");
    assert_eq!(v(0x0d, &1_u32.to_le_bytes()).unwrap(), "true");
    assert_eq!(v(0x02, b"ansi\0\0").unwrap(), "ansi");
    assert_eq!(v(0x10, &0x10_u32.to_le_bytes()).unwrap(), "0x10");
    assert_eq!(v(0x10, &0x10_u64.to_le_bytes()).unwrap(), "0x10");
    assert_eq!(v(0x15, &0xab_u64.to_le_bytes()).unwrap(), "0xab");
    let mut st = Vec::new();
    for n in [2026_u16, 11, 0, 24, 3, 15, 22, 123] {
        st.extend_from_slice(&n.to_le_bytes());
    }
    assert_eq!(v(0x12, &st).unwrap(), "2026-11-24T03:15:22.123Z");
    st[2] = 13;
    assert!(v(0x12, &st).is_err());
    assert!(v(0x08, &[1, 2]).unwrap_err().contains("bytes"));
    assert!(v(0x81, &[0, 0]).unwrap_err().contains("not read"));
    assert!(v(0x13, &[1, 9, 0]).is_err());
    assert!(v(0x11, &u64::MAX.to_le_bytes()).is_err());
}

#[test]
fn zero_padding_up_to_the_free_offset_is_not_damage() {
    // An archived chunk: free-space offset at the chunk end, zero padding
    // after the last record, checksums recomputed.
    let mut d = fixture::file(&pair());
    let chunk = HEADER_SIZE;
    d[chunk + 48..chunk + 52].copy_from_slice(&(CHUNK_SIZE as u32).to_le_bytes());
    let data_crc = crc32(&d[chunk + CHUNK_HEADER_SIZE..chunk + CHUNK_SIZE]);
    d[chunk + 52..chunk + 56].copy_from_slice(&data_crc.to_le_bytes());
    let mut c = Crc32::new();
    c.update(&d[chunk..chunk + 120]);
    c.update(&d[chunk + 128..chunk + CHUNK_HEADER_SIZE]);
    let h = c.finish();
    d[chunk + 124..chunk + 128].copy_from_slice(&h.to_le_bytes());
    let (ok, bad) = read_all(&d);
    assert!(bad.is_empty(), "{bad:?}");
    assert_eq!(ok.len(), 2);
    // A non-zero byte after the last record is still damage.
    let end = HEADER_SIZE + CHUNK_HEADER_SIZE;
    let size = u32_at(&d, end + 4).unwrap() as usize;
    let size2 = u32_at(&d, end + size + 4).unwrap() as usize;
    let mut d2 = d.clone();
    d2[chunk + 120] = 0x4;
    d2[end + size + size2 + 10] = 1;
    assert_eq!(
        read_all(&d2).1,
        [RecordError::Layout(0, "no record signature")]
    );
}

#[test]
fn a_cut_short_record_header_is_reported() {
    let mut d = unchecked();
    let chunk = HEADER_SIZE;
    let end = HEADER_SIZE + CHUNK_HEADER_SIZE;
    let size = u32_at(&d, end + 4).unwrap() as usize;
    let size2 = u32_at(&d, end + size + 4).unwrap() as usize;
    let free = CHUNK_HEADER_SIZE + size + size2 + 10;
    d[chunk + 48..chunk + 52].copy_from_slice(&(free as u32).to_le_bytes());
    d[end + size + size2] = 0x2a;
    let (ok, bad) = read_all(&d);
    assert_eq!(ok.len(), 2);
    assert_eq!(
        bad,
        [RecordError::Layout(0, "a record header is cut short")]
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
    assert!(bad.is_empty(), "{bad:?}");
    let f = &ok[0].decoded.record.fields;
    assert!(!f.contains_key("Note"));
    assert_eq!(f["Id"], "{00112233-4455-6677-8899-AABBCCDDEEFF}");
}

#[test]
fn empty_fixed_width_values_fail_and_ansi_must_be_ascii() {
    let v = |kind, bytes: &[u8]| render_value(super::Value { kind, bytes, at: 0 }).map_err(|e| e.0);
    assert!(v(0x08, &[]).is_err());
    assert!(v(0x02, &[0xe9]).unwrap_err().contains("ASCII"));
    let mut st = Vec::new();
    for n in [2026_u16, 11, 0, 24, 3, 15, 22, 1000] {
        st.extend_from_slice(&n.to_le_bytes());
    }
    assert!(v(0x12, &st).is_err());
}

#[test]
fn xml_keeps_what_xml_allows() {
    let mut out = String::new();
    push_escaped(&mut out, "a\u{85}b\u{1}\t\u{fffe}", false);
    assert_eq!(out, "a\u{85}b\u{fffd}\t\u{fffd}");
}

#[test]
fn attribute_text_is_charged_to_the_budget() {
    // One value substituted into an attribute again and again (a template
    // may reference a value any number of times) must hit the byte budget,
    // though it adds no node.
    let mut r = Renderer {
        chunk: &[],
        nodes: 0,
        max_nodes: 10,
        bytes: 0,
    };
    let mut stack = vec![Open {
        element: Element::default(),
        dependency: None,
        started: false,
        attr: Some(("a".into(), String::new(), true)),
    }];
    let piece = "x".repeat(60_000);
    let mut failed = None;
    for i in 0..100 {
        if let Err(e) = r.text(&mut stack, piece.clone(), false) {
            failed = Some((i, e.0));
            break;
        }
    }
    let (i, why) = failed.expect("the budget must stop it");
    assert!(why.contains("bytes"), "{why}");
    assert!(i * 60_000 * 6 <= decode::MAX_XML + 60_000 * 6);
    assert_eq!(r.nodes, 0);
}
