//! Test fixtures: `fileid.v1` records, events and IDs.

use palisade_proto::comms::repo::IdentityContent;
use palisade_proto::events::{Event, HostId, Sha256Hex, Timestamp, Uuid7};
use serde_json::{Value, json};

use super::evidence::{Evidence, Execution, Sighting};

/// A content hash made from `n`.
pub fn sha(n: u8) -> Sha256Hex {
    Sha256Hex::from_bytes([n; 32])
}

/// A UUIDv7 made from `n`.
pub fn uuid(n: u32) -> Uuid7 {
    format!("01900000-0000-7000-8000-{n:012x}").parse().unwrap()
}

/// A device made from `n`.
pub fn device(n: u32) -> HostId {
    HostId(uuid(0x00d0_0000 + n))
}

/// Seconds after 2026-11-01 as a timestamp.
pub fn at(secs: i64) -> Timestamp {
    Timestamp::from_unix_micros((1_793_491_200 + secs) * 1_000_000).unwrap()
}

/// A new-ID source counting up from 1000.
pub fn ids() -> impl FnMut() -> Uuid7 + Send {
    let mut n = 1000;
    move || {
        n += 1;
        uuid(n)
    }
}

/// A `fileid.v1` record builder.
#[derive(Clone, Debug)]
pub struct Rec(serde_json::Map<String, Value>);

fn computed(v: Value) -> Value {
    json!({"status": "computed", "value": v})
}

impl Rec {
    /// A PE of `sub_kind` (`exe`, `dll`, `driver`) with hash `sha`.
    pub fn pe(sha: Sha256Hex, sub_kind: &str) -> Self {
        let mut m = serde_json::Map::new();
        m.insert("schema".into(), json!("fileid.v1"));
        m.insert("library_version".into(), json!("0.1.0"));
        m.insert("content_sha256".into(), json!(sha.to_string()));
        m.insert(
            "hashes".into(),
            computed(json!({"sha256": sha.to_string(), "empty": false})),
        );
        m.insert(
            "kind".into(),
            computed(json!({"content_kind": "pe", "pe_sub_kind": sub_kind})),
        );
        m.insert(
            "pe".into(),
            computed(json!({"is_kernel_driver": sub_kind == "driver", "version": {}})),
        );
        m.insert(
            "signing_state".into(),
            computed(json!({"state": "unsigned", "signer": null})),
        );
        m.insert("masquerade".into(), json!({"score": 0}));
        Self(m)
    }

    /// A file of content kind `kind` (`script`, `msi`, `msix`, `text`).
    pub fn kind(sha: Sha256Hex, kind: &str) -> Self {
        let mut r = Self::pe(sha, "exe");
        r.0.insert("kind".into(), computed(json!({"content_kind": kind})));
        r.0.insert("pe".into(), json!({"status": "not_applicable"}));
        r
    }

    fn version_mut(&mut self) -> &mut serde_json::Map<String, Value> {
        self.0
            .get_mut("pe")
            .and_then(|p| p.get_mut("value"))
            .and_then(|v| v.get_mut("version"))
            .and_then(Value::as_object_mut)
            .unwrap()
    }

    /// Sets a version-resource member.
    pub fn version(mut self, key: &str, value: &str) -> Self {
        self.version_mut().insert(key.into(), json!(value));
        self
    }

    /// Product name, company and file and product version.
    pub fn product(self, company: &str, product: &str, version: &str) -> Self {
        self.version("company_name", company)
            .version("product_name", product)
            .version("file_version_quad", version)
            .version("product_version_quad", version)
    }

    /// Signed by a trusted `publisher` for `product`, with a leaf TBS hash.
    pub fn signed(mut self, publisher: &str, product: &str) -> Self {
        self.0.insert(
            "signing_state".into(),
            computed(json!({
                "state": "trusted",
                "signer": {
                    "publisher_name": publisher,
                    "product_name": product,
                    "leaf": {"tbs_hash_sha256": "ab".repeat(32)},
                },
            })),
        );
        self
    }

    /// Signed, but not by a trusted signer.
    pub fn untrusted(mut self, publisher: &str) -> Self {
        self.0.insert(
            "signing_state".into(),
            computed(json!({"state": "untrusted", "signer": {"publisher_name": publisher}})),
        );
        self
    }

    /// The effective file name.
    pub fn name(mut self, name: &str) -> Self {
        self.0.insert(
            "derived".into(),
            json!({"effective_file_name": {"value": name, "source": "original_file_name"}}),
        );
        self
    }

    /// Windows Installer codes.
    pub fn msi(mut self, product_code: &str, upgrade_code: &str) -> Self {
        self.0.insert(
            "installer".into(),
            computed(json!({"product_code": product_code, "upgrade_code": upgrade_code})),
        );
        self
    }

    /// A package family name.
    pub fn pfn(mut self, pfn: &str, framework: bool) -> Self {
        self.0.insert(
            "package".into(),
            computed(json!({"pfn": pfn, "is_framework": framework})),
        );
        self
    }

    /// The masquerade score.
    pub fn masquerade(mut self, score: u8) -> Self {
        self.0.insert("masquerade".into(), json!({"score": score}));
        self
    }

    /// The record as stored content.
    pub fn content(&self) -> IdentityContent {
        IdentityContent::from_record(Value::Object(self.0.clone())).unwrap()
    }

    /// The JSON object.
    pub fn map(&self) -> &serde_json::Map<String, Value> {
        &self.0
    }

    /// A record from a JSON object.
    pub fn from_map(m: serde_json::Map<String, Value>) -> Self {
        Self(m)
    }
}

/// Evidence builder.
#[derive(Default)]
pub struct Ev(pub Evidence);

impl Ev {
    /// Adds a file with its record, seen at `path` on `devices`.
    pub fn file(mut self, rec: &Rec, path: &str, devices: &[u32]) -> Self {
        let content = rec.content();
        let sha = content.sha256().unwrap();
        self.0.add_identity(sha, &content);
        for d in devices {
            self.0.add_sighting(
                sha,
                Sighting {
                    device: device(*d),
                    path: Some(path.to_owned()),
                    user_writable: Some(false),
                    fixed_volume: Some(true),
                    first_seen: Some(at(0)),
                },
            );
        }
        self
    }

    /// `count` runs of `exe` on `dev`.
    pub fn runs(mut self, exe: Sha256Hex, dev: u32, count: usize) -> Self {
        for i in 0..count {
            self.0.executions.push(Execution {
                device: device(dev),
                at: at(i64::try_from(i).unwrap()),
                sha256: exe,
                load: false,
                host: None,
                user: Some(format!("S-1-5-21-1-{dev}")),
                blocked: false,
                prevented: false,
                path: None,
                aggregate: None,
            });
        }
        self
    }

    /// `count` loads of `dll` into `host` on `dev`.
    pub fn loads(mut self, dll: Sha256Hex, host: Sha256Hex, dev: u32, count: usize) -> Self {
        for i in 0..count {
            self.0.executions.push(Execution {
                device: device(dev),
                at: at(i64::try_from(i).unwrap()),
                sha256: dll,
                load: true,
                host: Some(host),
                user: None,
                blocked: false,
                prevented: false,
                path: None,
                aggregate: None,
            });
        }
        self
    }

    /// The evidence.
    pub fn build(self) -> Evidence {
        self.0
    }
}

/// A minimal valid event of `event_type` on device `dev`.
pub fn event(event_type: &str, dev: u32, extra: Value) -> Event {
    let mut e = json!({
        "schema_version": "1.4.0",
        "event_id": uuid(0x0e00_0000).to_string(),
        "event_type": event_type,
        "category": match event_type {
            "library.decision" => "library",
            "driver.decision" => "driver",
            "script.decision" => "script",
            "installer.decision" => "installer",
            "agent.started" => "agent",
            _ => "execution",
        },
        "action": "execute",
        "outcome": "allowed",
        "severity": 3,
        "description": "test",
        "ts": "2026-11-02T00:00:00.000000Z",
        "clock_synced": true,
        "tenant_id": uuid(0x0f00_0000).to_string(),
        "host": {"id": device(dev).0.to_string()},
        "seq": 0,
    });
    if let (Some(o), Value::Object(x)) = (e.as_object_mut(), extra) {
        o.extend(x);
    }
    serde_json::from_value(e).unwrap()
}
