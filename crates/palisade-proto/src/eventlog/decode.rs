//! Decoding rendered event-log XML into mapping records (#58).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use crate::events::{Guid, Timestamp};
use crate::mapping::{MAX_RECORD_FIELDS, Record};
use palisade_fileid::package::xml::{self, Element, XmlError};

/// The largest rendered record accepted: 1 MiB.
pub const MAX_XML: usize = 1 << 20;

use super::os_ids::EVENT_NS;

/// A decoded record and its provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoded {
    /// The provider name.
    pub provider: String,
    /// `System/Computer`: the name of the device that wrote the record, if it says.
    pub computer: Option<String>,
    /// The record, ready for mapping.
    pub record: Record,
}

/// Why a rendered record was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Larger than [`MAX_XML`].
    TooLarge,
    /// Not well-formed or over the reader's limits.
    Xml(XmlError),
    /// The root is not an `Event` in the event schema namespace.
    NotAnEvent,
    /// A required system value is missing or malformed.
    System(&'static str),
    /// A field is malformed: its name and why.
    Field(String, &'static str),
    /// More than [`MAX_RECORD_FIELDS`] fields.
    TooManyFields,
}

crate::impl_display_error!(DecodeError {
    Self::TooLarge => "record larger than {MAX_XML} bytes",
    Self::Xml(e) => "{e}",
    Self::NotAnEvent => "not an event record",
    Self::System(what) => "bad or missing {what}",
    Self::Field(name, why) => "field {name:?}: {why}",
    Self::TooManyFields => "more than {MAX_RECORD_FIELDS} fields",
});

fn child<'a>(e: &'a Element, name: &str) -> Option<&'a Element> {
    e.child(&[EVENT_NS], name)
}

fn os_guid(text: &str) -> Option<Guid> {
    text.strip_prefix('{')?
        .strip_suffix('}')?
        .to_ascii_lowercase()
        .parse()
        .ok()
}

fn parse_ascii_u32(raw: &str) -> Option<u32> {
    let s = raw.trim();
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

fn parse_ascii_u64(raw: &str) -> Option<u64> {
    let s = raw.trim();
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

/// Decodes one rendered record.
pub fn decode(text: &[u8]) -> Result<Decoded, DecodeError> {
    if text.len() > MAX_XML {
        return Err(DecodeError::TooLarge);
    }
    let root = xml::parse(text).map_err(DecodeError::Xml)?;
    if root.name != "Event" || &*root.ns != EVENT_NS {
        return Err(DecodeError::NotAnEvent);
    }
    let system = child(&root, "System").ok_or(DecodeError::System("System"))?;
    let event_id = child(system, "EventID")
        .filter(|e| e.children.is_empty())
        .and_then(|e| parse_ascii_u32(&e.text))
        .ok_or(DecodeError::System("EventID"))?;
    let time_created = child(system, "TimeCreated")
        .and_then(|e| e.attr("SystemTime"))
        .and_then(|t| Timestamp::parse_utc(t).ok())
        .ok_or(DecodeError::System("TimeCreated"))?;
    let record_id = child(system, "EventRecordID")
        .map(|e| {
            if !e.children.is_empty() {
                return Err(DecodeError::System("EventRecordID"));
            }
            parse_ascii_u64(&e.text).ok_or(DecodeError::System("EventRecordID"))
        })
        .transpose()?;
    let opt_text = |name| {
        child(system, name)
            .map(|e| e.text.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let channel = opt_text("Channel");
    let computer = opt_text("Computer");
    let provider = child(system, "Provider")
        .and_then(|e| e.attr("Name"))
        .unwrap_or_default()
        .to_owned();
    let activity_id = child(system, "Correlation")
        .and_then(|e| e.attr("ActivityID"))
        .map(|t| os_guid(t).ok_or(DecodeError::System("Correlation ActivityID")))
        .transpose()?;

    let mut fields = BTreeMap::new();
    let mut put = |raw: &str, value: &str, allow_system_prefix: bool| -> Result<(), DecodeError> {
        let name: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
        if name.is_empty() {
            return Err(DecodeError::Field(name, "empty name"));
        }
        if !allow_system_prefix && name.starts_with("System.") {
            return Err(DecodeError::Field(name, "reserved prefix"));
        }
        if fields.len() == MAX_RECORD_FIELDS {
            return Err(DecodeError::TooManyFields);
        }
        // Event 4104 may split a script at whitespace. Preserve fragment bytes for
        // reassembly and its content hash.
        let value =
            if event_id == super::script_block::EVENT_SCRIPT_BLOCK && name == "ScriptBlockText" {
                value
            } else {
                value.trim()
            };
        if fields.insert(name.clone(), value.to_owned()).is_some() {
            return Err(DecodeError::Field(name, "repeated"));
        }
        Ok(())
    };
    if let Some(pid) = child(system, "Execution").and_then(|e| e.attr("ProcessID")) {
        put("System.ProcessID", pid, true)?;
    }
    if let Some(user) = child(system, "Security").and_then(|e| e.attr("UserID")) {
        put("System.UserID", user, true)?;
    }
    if let Some(data) = child(&root, "EventData") {
        for (i, d) in data
            .children
            .iter()
            .enumerate()
            .filter(|(_, d)| d.name == "Data")
        {
            if !d.children.is_empty() {
                return Err(DecodeError::Field(
                    format!("Data[{i}]"),
                    "has child elements",
                ));
            }
            let name = d
                .attr("Name")
                .map_or_else(|| format!("Data{i}"), str::to_owned);
            put(&name, &d.text, false)?;
        }
    }
    if let Some(body) = child(&root, "UserData").and_then(|u| u.children.first()) {
        for f in &body.children {
            if !f.children.is_empty() {
                return Err(DecodeError::Field(f.name.clone(), "has child elements"));
            }
            put(&f.name, &f.text, false)?;
        }
    }
    Ok(Decoded {
        provider,
        computer,
        record: Record {
            event_id,
            time_created,
            record_id,
            channel,
            activity_id,
            fields,
        },
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn code_integrity_userdata_and_positional_decode() {
        let ci = format!(
            "<Event xmlns=\"{EVENT_NS}\"><System><Provider Name=\"X-Windows-CodeIntegrity\" Guid=\"{{4ee76bd8-3cf4-44a0-a0ac-3937643e37a3}}\"/>\
             <EventID>3076</EventID><Version>5</Version><TimeCreated SystemTime=\"2026-11-24T03:15:22.1234567Z\"/>\
             <EventRecordID>42</EventRecordID><Correlation ActivityID=\"{{A244370E-44C9-4C06-B551-F6016E563076}}\"/>\
             <Execution ProcessID=\"4\" ThreadID=\"8\"/><Channel>X-Windows-CodeIntegrity/Operational</Channel>\
             <Computer>host-1.example.test</Computer><Security UserID=\"S-1-5-18\"/></System><EventData>\
             <Data Name=\"File Name\">\\Device\\HarddiskVolume3\\t\\a.exe</Data>\
             <Data Name=\"Requested Signing Level\">8</Data><Data Name=\"SHA256 Flat Hash\">AB12</Data></EventData></Event>"
        );
        let d = decode(ci.as_bytes()).unwrap();
        assert_eq!(
            (d.provider.as_str(), d.computer.as_deref()),
            ("X-Windows-CodeIntegrity", Some("host-1.example.test"))
        );
        let r = d.record;
        assert_eq!(
            (r.event_id, r.record_id, r.channel.as_deref()),
            (3076, Some(42), Some("X-Windows-CodeIntegrity/Operational"))
        );
        assert_eq!(
            r.activity_id.unwrap().to_string(),
            "a244370e-44c9-4c06-b551-f6016e563076"
        );
        assert_eq!(
            r.time_created,
            Timestamp::parse_utc("2026-11-24T03:15:22.123456Z").unwrap()
        );
        for (k, v) in [
            ("FileName", "\\Device\\HarddiskVolume3\\t\\a.exe"),
            ("RequestedSigningLevel", "8"),
            ("SHA256FlatHash", "AB12"),
            ("System.ProcessID", "4"),
            ("System.UserID", "S-1-5-18"),
        ] {
            assert_eq!(r.fields[k], v);
        }

        let ud = format!(
            "<Event xmlns=\"{EVENT_NS}\"><System><Provider Name=\"X-Windows-RuleCollections\"/>\
             <EventID>8004</EventID><TimeCreated SystemTime=\"2026-11-24T03:15:22.000Z\"/></System>\
             <UserData><RuleAndFileData xmlns=\"urn:x\"><PolicyName>EXE</PolicyName>\
             <RuleId>{{00000000-0000-0000-0000-000000000000}}</RuleId><FilePath>%OSDRIVE%\\t\\a.exe</FilePath><Unnamed/></RuleAndFileData></UserData></Event>"
        );
        let r = decode(ud.as_bytes()).unwrap().record;
        assert_eq!(
            (r.event_id, r.record_id, r.activity_id, r.channel),
            (8004, None, None, None)
        );
        assert_eq!(
            (
                r.fields["PolicyName"].as_str(),
                r.fields["FilePath"].as_str(),
                r.fields["Unnamed"].as_str()
            ),
            ("EXE", "%OSDRIVE%\\t\\a.exe", "")
        );

        let pos = format!(
            "<Event xmlns=\"{EVENT_NS}\"><System><EventID>16387</EventID><TimeCreated SystemTime=\"2026-11-24T03:15:22Z\"/></System>\
             <EventData><Data>a</Data><Other/><Data>b</Data></EventData></Event>"
        );
        let r = decode(pos.as_bytes()).unwrap().record;
        assert_eq!(
            (r.fields["Data0"].as_str(), r.fields["Data2"].as_str()),
            ("a", "b")
        );
    }

    #[test]
    fn malformed_records_fail_closed() {
        let bad = |x: String| decode(x.as_bytes()).unwrap_err();
        let sys = "<EventID>1</EventID><TimeCreated SystemTime=\"2026-11-24T03:15:22Z\"/>";
        let with_data = |d: &str| {
            format!(
                "<Event xmlns=\"{EVENT_NS}\"><System>{sys}</System><EventData>{d}</EventData></Event>"
            )
        };
        assert_eq!(
            decode(&vec![b' '; MAX_XML + 1]).unwrap_err(),
            DecodeError::TooLarge
        );
        assert!(matches!(bad("<a".into()), DecodeError::Xml(_)));
        assert!(matches!(
            bad("<!DOCTYPE x [<!ENTITY e \"x\">]><Event/>".into()),
            DecodeError::Xml(_)
        ));
        for (xml, err) in [
            ("<Event/>".into(), DecodeError::NotAnEvent),
            (
                format!("<Event xmlns=\"{EVENT_NS}\"/>"),
                DecodeError::System("System"),
            ),
            (
                format!(
                    "<Event xmlns=\"{EVENT_NS}\"><System><EventID>x</EventID></System></Event>"
                ),
                DecodeError::System("EventID"),
            ),
            (
                format!(
                    "<Event xmlns=\"{EVENT_NS}\"><System><EventID>1</EventID></System></Event>"
                ),
                DecodeError::System("TimeCreated"),
            ),
            (
                format!(
                    "<Event xmlns=\"{EVENT_NS}\"><System>{sys}<EventRecordID>-1</EventRecordID></System></Event>"
                ),
                DecodeError::System("EventRecordID"),
            ),
            (
                format!(
                    "<Event xmlns=\"{EVENT_NS}\"><System>{sys}<Correlation ActivityID=\"a244370e-44c9-4c06-b551-f6016e563076\"/></System></Event>"
                ),
                DecodeError::System("Correlation ActivityID"),
            ),
            (
                with_data(
                    "<Data Name=\"A\">1</Data><Data Name=\"A B\">2</Data><Data Name=\"AB\">3</Data>",
                ),
                DecodeError::Field("AB".into(), "repeated"),
            ),
            (
                with_data("<Data Name=\" \">1</Data>"),
                DecodeError::Field(String::new(), "empty name"),
            ),
            (
                with_data("<Data Name=\"System.ProcessID\">4</Data>"),
                DecodeError::Field("System.ProcessID".into(), "reserved prefix"),
            ),
            (
                format!(
                    "<Event xmlns=\"{EVENT_NS}\"><System><EventID>+1</EventID><TimeCreated SystemTime=\"2026-11-24T03:15:22Z\"/></System></Event>"
                ),
                DecodeError::System("EventID"),
            ),
            (
                format!(
                    "<Event xmlns=\"{EVENT_NS}\"><System>{sys}<EventRecordID>+42</EventRecordID></System></Event>"
                ),
                DecodeError::System("EventRecordID"),
            ),
        ] {
            assert_eq!(bad(xml), err);
        }
        assert!(matches!(
            bad(with_data("<Data Name=\"A\"><x/></Data>")),
            DecodeError::Field(_, "has child elements")
        ));
        let many: String = (0..=MAX_RECORD_FIELDS)
            .map(|i| format!("<Data Name=\"F{i}\">x</Data>"))
            .collect();
        assert_eq!(bad(with_data(&many)), DecodeError::TooManyFields);
        assert!(matches!(
            bad(format!(
                "<Event xmlns=\"{EVENT_NS}\"><System>{sys}</System><UserData><R><F><x/></F></R></UserData></Event>"
            )),
            DecodeError::Field(_, "has child elements")
        ));
        for e in [
            DecodeError::TooLarge,
            DecodeError::NotAnEvent,
            DecodeError::System("x"),
            DecodeError::Field("a".into(), "b"),
            DecodeError::TooManyFields,
            DecodeError::Xml(XmlError("x".into())),
        ] {
            assert!(!e.to_string().is_empty());
        }
    }
}
