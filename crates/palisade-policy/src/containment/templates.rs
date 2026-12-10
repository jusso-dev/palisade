//! Built-in containment profiles (#173): the restrict-mode profile for
//! unknown applications, and the template pack.
//!
//! The templates ship in `audit` mode and are ordinary profiles: a tenant
//! copies one, edits it and raises its `version`. Their IDs are fixed so
//! a tenant's copy can say which template it came from.

use palisade_core::Uuid7;

use super::model::{
    Attachment, ContainmentMode, ContainmentProfile, Effect, Exception, Inherit, NetworkClass,
    NetworkDestination, NetworkPattern, Operation, ResourcePattern, Section, SectionKind, Stance,
    Target,
};
use crate::model::ContainmentProfileRef;

const fn id(n: u8) -> ContainmentProfileRef {
    match Uuid7::from_bytes([
        0x01, 0x93, 0x6b, 0x2e, 0x8c, 0x4a, 0x7b, 0x3d, 0x9f, 0x21, 0x0c, 0x0a, 0x00, 0x00, 0x00, n,
    ]) {
        Some(u) => ContainmentProfileRef(u),
        None => panic!("template IDs are UUIDv7"),
    }
}

/// The ID of the built-in restrict-mode profile.
pub const RESTRICT_PROFILE_ID: ContainmentProfileRef = id(1);
/// The ID of the scripting-host template.
pub const SCRIPT_HOSTS_ID: ContainmentProfileRef = id(2);
/// The ID of the living-off-the-land binaries template.
pub const LOLBINS_ID: ContainmentProfileRef = id(3);
/// The ID of the remote-management tools template.
pub const REMOTE_MANAGEMENT_ID: ContainmentProfileRef = id(4);
/// The ID of the document and browsing applications template (office
/// suite, browsers, mail clients and PDF readers; #182).
pub const DOCUMENT_APPS_ID: ContainmentProfileRef = id(5);

/// The script hosts the scripting template targets and blocks.
pub const SCRIPT_HOSTS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "powershell_ise.exe",
    "cmd.exe",
    "cscript.exe",
    "wscript.exe",
    "mshta.exe",
];

/// The binaries the living-off-the-land template targets.
pub const LOLBINS: &[&str] = &[
    "regsvr32.exe",
    "rundll32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "msbuild.exe",
    "installutil.exe",
    "forfiles.exe",
    "schtasks.exe",
    "wmic.exe",
    "curl.exe",
    "robocopy.exe",
    "xcopy.exe",
];

/// Autostart registry keys. The vendor component of the path is a
/// wildcard, so the pattern matches the OS's key without naming it.
pub const AUTOSTART_KEYS: &[&str] = &[
    r"HKLM\SOFTWARE\*\Windows\CurrentVersion\Run\**",
    r"HKLM\SOFTWARE\*\Windows\CurrentVersion\RunOnce\**",
    r"HKLM\SOFTWARE\WOW6432Node\*\Windows\CurrentVersion\Run\**",
    r"HKLM\SOFTWARE\WOW6432Node\*\Windows\CurrentVersion\RunOnce\**",
    r"HKCU\SOFTWARE\*\Windows\CurrentVersion\Run\**",
    r"HKCU\SOFTWARE\*\Windows\CurrentVersion\RunOnce\**",
    r"HKU\*\SOFTWARE\*\Windows\CurrentVersion\Run\**",
    r"HKU\*\SOFTWARE\*\Windows\CurrentVersion\RunOnce\**",
    r"HKLM\SYSTEM\CurrentControlSet\Services\**",
];

fn images(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| format!(r"**\{n}")).collect()
}

fn exception(resource: ResourcePattern, ops: &[Operation], effect: Option<Effect>) -> Exception {
    Exception {
        resource,
        operations: ops.to_vec(),
        effect,
        break_inheritance: false,
        comment: None,
    }
}

fn path(p: &str) -> ResourcePattern {
    ResourcePattern::Path(p.to_owned())
}

fn class(c: NetworkClass) -> ResourcePattern {
    ResourcePattern::Network(NetworkPattern {
        to: NetworkDestination::Class(c),
        ports: Vec::new(),
    })
}

fn section(kind: SectionKind, stance: Stance, exceptions: Vec<Exception>) -> Section {
    Section {
        kind,
        mode: None,
        section_mode_override: false,
        stance,
        exceptions,
    }
}

fn block_internet() -> Section {
    section(
        SectionKind::NetworkApp,
        Stance::AllowAllExcept,
        vec![exception(class(NetworkClass::Internet), &[], None)],
    )
}

fn block_launching(names: &[&str]) -> Section {
    section(
        SectionKind::ChildProcess,
        Stance::AllowAllExcept,
        images(names)
            .into_iter()
            .map(|p| exception(path(&p), &[], None))
            .collect(),
    )
}

fn profile(
    id: ContainmentProfileRef,
    name: &str,
    description: &str,
    mode: ContainmentMode,
    scope: Attachment,
    sections: Vec<Section>,
) -> ContainmentProfile {
    ContainmentProfile {
        id,
        name: name.to_owned(),
        description: Some(description.to_owned()),
        version: 1,
        mode,
        scope,
        inherit: Inherit::Descendants,
        sections,
        schedule: None,
        expires_at: None,
        notify: false,
        log: true,
        owner: Some("palisade".to_owned()),
        justification: None,
        ticket_ref: None,
        review_by: None,
    }
}

/// The built-in restrict-mode profile for unknown and unhandled
/// applications. Such an application runs, but cannot reach the internet,
/// the intranet or network shares, cannot open other processes, and cannot
/// write outside its own folder and `%TEMP%`. Enforced, and applied to
/// every process no rule permitted.
#[must_use]
pub fn restrict_profile() -> ContainmentProfile {
    const MODIFY: &[Operation] = &[
        Operation::Write,
        Operation::Create,
        Operation::Delete,
        Operation::Rename,
    ];
    profile(
        RESTRICT_PROFILE_ID,
        "Restrict mode",
        "Runs an unknown application without network, share, cross-process or broad write access.",
        ContainmentMode::Enforce,
        Attachment::Standalone {
            target: Target::AnyUnpermitted,
            conditions: None,
        },
        vec![
            section(
                SectionKind::NetworkApp,
                Stance::DenyAllExcept,
                vec![exception(class(NetworkClass::Loopback), &[], None)],
            ),
            section(
                SectionKind::ProcessAccess,
                Stance::DenyAllExcept,
                Vec::new(),
            ),
            section(
                SectionKind::File,
                Stance::AllowAllExcept,
                vec![
                    exception(path(r"\\**"), &[], Some(Effect::Deny)),
                    exception(path(r"%APPDIR%\**"), MODIFY, Some(Effect::Allow)),
                    exception(path(r"%TEMP%\**"), MODIFY, Some(Effect::Allow)),
                    exception(path("**"), MODIFY, Some(Effect::Deny)),
                ],
            ),
        ],
    )
}

/// The template pack, in `audit` mode.
#[must_use]
pub fn template_pack() -> Vec<ContainmentProfile> {
    let mut hosts_and_lolbins: Vec<&str> = SCRIPT_HOSTS.to_vec();
    hosts_and_lolbins.extend_from_slice(LOLBINS);
    vec![
        profile(
            SCRIPT_HOSTS_ID,
            "Scripting hosts",
            "Blocks internet access, launching other script hosts, and writes to autostart keys.",
            ContainmentMode::Audit,
            Attachment::Standalone {
                target: Target::ProcessTreeOf {
                    images: images(SCRIPT_HOSTS),
                },
                conditions: None,
            },
            vec![
                block_internet(),
                block_launching(SCRIPT_HOSTS),
                section(
                    SectionKind::Registry,
                    Stance::AllowAllExcept,
                    AUTOSTART_KEYS
                        .iter()
                        .map(|k| {
                            exception(
                                path(k),
                                &[Operation::Write, Operation::Create, Operation::Delete],
                                None,
                            )
                        })
                        .collect(),
                ),
            ],
        ),
        profile(
            LOLBINS_ID,
            "Living-off-the-land binaries",
            "Blocks internet access except to destinations listed before the final deny.",
            ContainmentMode::Audit,
            Attachment::Standalone {
                target: Target::ProcessTreeOf {
                    images: images(LOLBINS),
                },
                conditions: None,
            },
            vec![block_internet()],
        ),
        profile(
            REMOTE_MANAGEMENT_ID,
            "Remote-management tools",
            "Restricts file access to the tool's folder, the OS folder and approved script \
             folders, and blocks network shares. Attach it from the tool's allow rule.",
            ContainmentMode::Audit,
            Attachment::Attached,
            vec![section(
                SectionKind::File,
                Stance::DenyAllExcept,
                vec![
                    exception(path(r"\\**"), &[], Some(Effect::Deny)),
                    exception(path(r"%APPDIR%\**"), &[], None),
                    exception(path(r"%TEMP%\**"), &[], None),
                    exception(
                        path(r"C:\Windows\**"),
                        &[Operation::Read, Operation::Execute],
                        None,
                    ),
                    exception(
                        path(r"C:\ProgramData\Palisade\ApprovedScripts\**"),
                        &[],
                        None,
                    ),
                ],
            )],
        ),
        profile(
            DOCUMENT_APPS_ID,
            "Document and browsing applications",
            "For the office suite, browsers, mail clients and PDF readers: blocks launching \
             script hosts and living-off-the-land binaries. Attach it from the application's \
             allow rule.",
            ContainmentMode::Audit,
            Attachment::Attached,
            vec![block_launching(&hosts_and_lolbins)],
        ),
    ]
}
