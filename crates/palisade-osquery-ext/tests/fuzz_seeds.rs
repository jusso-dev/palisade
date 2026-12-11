//! Seed writer for the `osquery_reply_parse` fuzz target (`cargo xtask fuzz`).

use std::path::Path;

use palisade_proto::local::{Outcome, Reply, Row};

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_osquery_reply_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let json = |v: serde_json::Value| Reply::json_ok(v.to_string());
    let seeds = [
        (
            "status",
            Reply {
                state: "running".into(),
                ..Reply::empty(Outcome::Ok)
            },
        ),
        (
            "subsystems",
            Reply {
                state: "degraded".into(),
                subsystems: vec![Row {
                    name: "ipc".into(),
                    status: "warn".into(),
                    restarts: 1,
                }],
                ..Reply::empty(Outcome::Ok)
            },
        ),
        (
            "policy",
            json(serde_json::json!({
                "version": 42, "bundle_sha256": "ab", "mode": "Enforce", "stale": false,
                "pending_version": null, "rule_set_count": 2, "rule_count": 7,
            })),
        ),
        (
            "events",
            json(serde_json::json!({"filter": "", "count": 1, "events": [{
                "recorded_at": "2026-12-01T10:00:00.000000Z", "outcome": "block",
                "path": "C:\\lab.exe", "policy_version": 1, "rule_id": "r-1",
            }]})),
        ),
        (
            "identity",
            json(serde_json::json!({
                "name": {"file_name": "a.exe", "extension": "exe"},
                "size": {"status": "computed", "value": 10},
                "hashes": {"status": "computed", "value": {"sha256": "cd"}},
            })),
        ),
        (
            "counters",
            json(serde_json::json!({"policy_version": 1, "counters": [
                {"rule_id": "r-1", "hits_total": 3, "distinct_objects": 1},
            ]})),
        ),
        ("denied", Reply::empty(Outcome::Denied)),
        ("reconnect", Reply::empty(Outcome::Reconnect)),
    ];
    for (name, reply) in seeds {
        std::fs::write(
            dir.join(format!("seed-{name}")),
            reply.encode_frame().unwrap(),
        )
        .unwrap();
    }
}
