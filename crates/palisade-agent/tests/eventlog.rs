//! Event-log ingest fixtures and native activation evidence (#58).

// Test code: helpers outside `#[test]` functions may unwrap or expect, since
// a failure there should fail the test loudly.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use palisade_agent::eventlog::os_ids::EVENT_NS as NS;

fn ci(event_id: u32, data: &[(&str, &str)]) -> String {
    let data: String = data
        .iter()
        .map(|(k, v)| format!("<Data Name=\"{k}\">{v}</Data>"))
        .collect();
    format!(
        "<Event xmlns=\"{NS}\"><System><Provider Name=\"X-Windows-CodeIntegrity\"/>\
         <EventID>{event_id}</EventID><TimeCreated SystemTime=\"2026-11-24T03:15:22.1234567Z\"/>\
         <EventRecordID>1</EventRecordID>\
         <Correlation ActivityID=\"{{A244370E-44C9-4C06-B551-F6016E563076}}\"/>\
         <Execution ProcessID=\"4\" ThreadID=\"8\"/><Security UserID=\"S-1-5-18\"/>\
         </System><EventData>{data}</EventData></Event>"
    )
}

/// Seeds for the `eventlog_records` fuzz target: one byte for the source,
/// then rendered XML.
///
/// ```sh
/// PALISADE_FUZZ_SEED_DIR=target/seeds \
///     cargo test -p palisade-agent --test eventlog -- --ignored write_eventlog_fuzz_seeds
/// ```
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_eventlog_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let seeds = [
        (
            0_u8,
            ci(
                3076,
                &[
                    ("File Name", "\\Device\\HarddiskVolume3\\t\\a.exe"),
                    ("Requested Signing Level", "2"),
                    ("Validated Signing Level", "1"),
                    ("Status", "0xc0e90002"),
                    ("SI Signing Scenario", "1"),
                    ("TotalSignatureCount", "0"),
                ],
            ),
        ),
        (
            0,
            ci(3099, &[("PolicyIdBuffer", "Base"), ("Options", "0x10004")]),
        ),
        (
            1,
            format!(
                "<Event xmlns=\"{NS}\"><System><EventID>8004</EventID>\
                 <TimeCreated SystemTime=\"2026-11-24T03:15:22Z\"/></System>\
                 <UserData><RuleAndFileData><PolicyNameBuffer>EXE</PolicyNameBuffer>\
                 <FullFilePathBuffer>C:\\t\\a.exe</FullFilePathBuffer>\
                 <TargetProcessId>7</TargetProcessId></RuleAndFileData></UserData></Event>"
            ),
        ),
        (
            2,
            format!(
                "<Event xmlns=\"{NS}\"><System><EventID>16387</EventID>\
                 <TimeCreated SystemTime=\"2026-11-24T03:15:22Z\"/></System>\
                 <EventData><Data Name=\"Title\">t</Data></EventData></Event>"
            ),
        ),
    ];
    for (i, (source, xml)) in seeds.iter().enumerate() {
        let mut bytes = vec![*source];
        bytes.extend_from_slice(xml.as_bytes());
        std::fs::write(dir.join(format!("seed-{i}")), bytes).unwrap();
    }
}

/// Compare a policy XML's documented options to the 3099 for that GUID.
/// The option indexes used by the policy-management cmdlets differ from
/// the bit addresses in the event. Check the option names independently.
fn verify_xml_options(
    xml: &[u8],
    inventory: &palisade_agent::eventlog::inventory::PolicyInventory,
) {
    use palisade_agent::eventlog::os_ids::POLICY_XML_NS;
    use palisade_proto::events::Guid;
    use std::collections::BTreeSet;
    let root = palisade_fileid::package::xml::parse(xml).unwrap();
    let ns = &[POLICY_XML_NS];
    assert_eq!(root.name, "SiPolicy");
    assert_eq!(root.ns.as_ref(), POLICY_XML_NS);
    let guid = |v: &str| {
        v.trim()
            .trim_matches(['{', '}'])
            .to_ascii_lowercase()
            .parse::<Guid>()
            .unwrap()
    };
    let required_id = guid(&root.child(ns, "PolicyID").unwrap().text);
    let activated = inventory
        .policies()
        .find(|p| p.guid.as_deref().is_some_and(|g| guid(g) == required_id))
        .expect("no retained activation for the policy XML GUID");
    assert!(
        activated.options.is_some(),
        "3099 lacks a parseable Options field"
    );
    let names = activated.option_names();
    let options = root
        .child(ns, "Rules")
        .unwrap()
        .children_named(ns, "Rule")
        .map(|rule| rule.child(ns, "Option").unwrap().text.trim())
        .collect::<BTreeSet<_>>();
    // These options cover the portable fixture and audit-mode lab evidence.
    for (xml_name, canonical) in [
        ("Enabled:UMCI", "UMCI"),
        ("Enabled:Allow Supplemental Policies", "AllowSupplemental"),
        ("Enabled:Audit Mode", "Audit"),
        ("Enabled:Unsigned System Integrity Policy", "UnsignedSIP"),
        ("Enabled:Advanced Boot Options Menu", "AdvancedBootMenu"),
        ("Enabled:Managed Installer", "ManagedInstaller"),
        ("Enabled:Update Policy No Reboot", "UpdatePolicyNoReboot"),
    ] {
        assert_eq!(
            options.contains(xml_name),
            names.contains(&canonical),
            "{xml_name}"
        );
    }
}

#[test]
fn reference_xml_options_agree_with_the_repository_3099_fixture() {
    use palisade_agent::eventlog::{decode, inventory::PolicyInventory, os_ids::POLICY_XML_NS};
    // Handwritten policy metadata paired with the existing synthetic rendered record.
    let reference = format!(
        r#"<SiPolicy xmlns="{POLICY_XML_NS}"><PolicyID>{{A244370E-44C9-4C06-B551-F6016E563076}}</PolicyID><Rules>
      <Rule><Option>Enabled:UMCI</Option></Rule>
      <Rule><Option>Enabled:Unsigned System Integrity Policy</Option></Rule>
      <Rule><Option>Enabled:Advanced Boot Options Menu</Option></Rule>
      <Rule><Option>Enabled:Update Policy No Reboot</Option></Rule>
      </Rules></SiPolicy>"#
    );
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../palisade-proto/tests/fixtures/mappings/ci_3099_policy.json"
    ))
    .unwrap();
    let fields = fixture["record"]["fields"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str().unwrap()))
        .collect::<Vec<_>>();
    let mut inventory = PolicyInventory::default();
    let record = decode::decode(ci(3099, &fields).as_bytes()).unwrap().record;
    assert!(inventory.observe(&record));
    verify_xml_options(reference.as_bytes(), &inventory);
    assert_eq!(
        inventory
            .policies()
            .next()
            .unwrap()
            .options
            .unwrap()
            .unknown_bits(),
        0x8000_1000
    );
}

/// Read-only comparison on Windows 11 22H2+ or Server 2025 with retained 3099 records.
#[cfg(windows)]
#[test]
#[ignore = "requires the OS policy tool and retained Code Integrity activation events"]
fn native_policy_activation_inventory() {
    let (inventory, active, count) = native_inventory();
    let matching = inventory
        .policies()
        .filter(|p| {
            p.options.is_some()
                && p.guid.as_ref().is_some_and(|g| {
                    active.contains(&g.trim_matches(['{', '}']).to_ascii_lowercase())
                })
        })
        .count();
    assert!(
        matching > 0,
        "no retained activation with decoded options matches an active OS policy"
    );
    println!(
        "{count} retained activations, {} active policy GUIDs, {matching} matched",
        active.len()
    );
}

#[cfg(windows)]
#[test]
#[ignore = "requires PALISADE_TEST_NATIVE_POLICY_XML for the deployed policy revision and retained 3099"]
fn native_activation_options_match_deployed_xml() {
    let reference = std::fs::read(
        std::env::var_os("PALISADE_TEST_NATIVE_POLICY_XML")
            .expect("set PALISADE_TEST_NATIVE_POLICY_XML to the deployed XML revision"),
    )
    .unwrap();
    let (inventory, _, _) = native_inventory();
    verify_xml_options(&reference, &inventory);
}

#[cfg(windows)]
fn native_inventory() -> (
    palisade_agent::eventlog::inventory::PolicyInventory,
    std::collections::BTreeSet<String>,
    usize,
) {
    use palisade_agent::eventlog::{Source, decode, inventory::PolicyInventory, spec_for};
    use serde::Deserialize;
    use std::collections::BTreeSet;

    #[derive(Deserialize)]
    struct Evidence {
        records: Vec<String>,
        active: BTreeSet<String>,
    }

    let command = r"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$channel = Get-WinEvent -ListLog '*-Windows-CodeIntegrity/Operational'
$records = @(Get-WinEvent -FilterHashtable @{LogName=$channel.LogName; Id=3099} -MaxEvents 128 |
    ForEach-Object { $_.ToXml() })
$policies = & $env:PALISADE_TEST_POLICY_TOOL -lp -json
if ($LASTEXITCODE -ne 0) { throw 'Policy enumeration failed' }
$active = @(($policies | Out-String | ConvertFrom-Json).Policies |
    Where-Object { $_.IsEnforced -eq $true } |
    ForEach-Object { ([guid]$_.PolicyID).ToString() })
[Console]::Write((ConvertTo-Json -Compress -InputObject @{records=$records; active=$active}))
";
    let tool = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("System32")
        .join(palisade_agent::eventlog::os_ids::POLICY_LIST_EXECUTABLE);
    let output = std::process::Command::new("powershell.exe")
        .env("PALISADE_TEST_POLICY_TOOL", tool)
        .args(["-NoProfile", "-NonInteractive", "-Command", command])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let evidence: Evidence = serde_json::from_slice(&output.stdout).unwrap();
    let mut inventory = PolicyInventory::default();
    for xml in &evidence.records {
        let decoded = decode::decode(xml.as_bytes()).unwrap();
        assert_eq!(decoded.record.event_id, 3099);
        assert_eq!(
            decoded
                .record
                .channel
                .as_deref()
                .and_then(spec_for)
                .map(|s| s.source),
            Some(Source::CodeIntegrity)
        );
        inventory.observe(&decoded.record);
    }
    (inventory, evidence.active, evidence.records.len())
}
