//! The shipped attack-chain rule library (#175).
//!
//! Each rule is a set of parent → child chains that are rarely legitimate
//! and often seen in intrusions. The library is versioned: a rule keeps its
//! ID for ever, a change to what it matches bumps [`LIBRARY_VERSION`], and
//! a policy turns each rule off, to audit or to enforce by ID
//! ([`super::model::LibrarySelection`]). Rules marked
//! [`LibraryRule::kill_parent_eligible`] are confident enough that a policy
//! may also terminate the requesting process.
//!
//! Products are named by role, never by vendor (`docs/NAMING.md`); the
//! image file names are the operating system's identifiers for them.

use super::model::{CmdlineMatch, ControlEntry, Depth, EntryAction, ImageMatch, RuleState};

/// The library version. Bump the minor version when a rule is added and
/// the patch version when a rule's match changes.
pub const LIBRARY_VERSION: &str = "1.0.0";

/// One shipped rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibraryRule {
    /// The stable ID, used in policies and events.
    pub id: &'static str,
    /// A short title.
    pub title: &'static str,
    /// What the chain is and why it is blocked.
    pub description: &'static str,
    /// The library version that added the rule.
    pub since: &'static str,
    /// The state when a policy does not choose one.
    pub default_state: RuleState,
    /// Whether a policy may choose [`RuleState::EnforceAndKillParent`].
    pub kill_parent_eligible: bool,
    /// The chains, any of which matches. Each is a deny entry.
    pub chains: Vec<ControlEntry>,
    /// Launches that match a chain but are allowed: shipped exceptions.
    pub exceptions: Vec<ControlEntry>,
    /// Child image names a chain never matches, whatever else is known. A
    /// name is chosen by whoever writes the file, so prefer an exception
    /// that also tests identity (signature, location).
    pub except_children: &'static [&'static str],
    /// Essential Eight / ISM controls the rule implements.
    pub ism: &'static [&'static str],
}

/// Office-suite executables (word processor, spreadsheet, presentation,
/// mail client, database, publisher, note-taking, diagramming).
pub const OFFICE_SUITE: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "msaccess.exe",
    "mspub.exe",
    "onenote.exe",
    "visio.exe",
    "wordpad.exe",
    "soffice.bin",
    "soffice.exe",
];

/// Script hosts and living-off-the-land binaries that office documents
/// abuse.
pub const SCRIPT_HOSTS_AND_LOLBINS: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "powershell_ise.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "msbuild.exe",
    "schtasks.exe",
    "wmic.exe",
    "forfiles.exe",
    "curl.exe",
    "hh.exe",
    "installutil.exe",
    "regasm.exe",
    "regsvcs.exe",
];

/// Script hosts.
pub const SCRIPT_HOSTS: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "powershell_ise.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
];

/// PDF readers.
pub const PDF_READERS: &[&str] = &[
    "acrord32.exe",
    "acrobat.exe",
    "foxitpdfreader.exe",
    "foxitreader.exe",
    "sumatrapdf.exe",
    "pdfxedit.exe",
];

/// Updaters PDF readers may start, by image name. A name alone is not an
/// identity: [`pdf_reader_updater_exception`] also requires a trusted
/// signature and a location a standard user cannot write to.
pub const PDF_READER_UPDATERS: &[&str] = &[
    "armsvc.exe",
    "adobearm.exe",
    "acrobatupdater.exe",
    "updater.exe",
    "werfault.exe",
];

/// Web browsers.
pub const BROWSERS: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "iexplore.exe",
];

/// Accessibility and logon binaries that a backdoor replaces or hijacks.
pub const ACCESSIBILITY_HOSTS: &[&str] = &[
    "winlogon.exe",
    "utilman.exe",
    "sethc.exe",
    "osk.exe",
    "narrator.exe",
    "magnify.exe",
    "displayswitch.exe",
    "atbroker.exe",
];

/// Directories a standard user can write to, as path wildcards.
pub const USER_WRITABLE_PATHS: &[&str] = &[
    r"*\users\*",
    r"*\appdata\*",
    r"*\temp\*",
    r"*\downloads\*",
    r"?:\programdata\*",
    r"\\*",
];

fn names(v: &[&str]) -> ImageMatch {
    ImageMatch::names(v.iter().copied())
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

fn chain(id: &str, parents: &[&str], child: ImageMatch, depth: Depth) -> ControlEntry {
    ControlEntry {
        parent_match: Some(names(parents)),
        depth,
        ..ControlEntry::new(id, EntryAction::Deny, child)
    }
}

fn with_cmdline(mut e: ControlEntry, m: CmdlineMatch) -> ControlEntry {
    e.cmdline_match = Some(m);
    e
}

/// The shipped rules, in a fixed order.
#[must_use]
#[expect(clippy::too_many_lines, reason = "one literal table")]
pub fn library_rules() -> Vec<LibraryRule> {
    vec![
        LibraryRule {
            id: "office_to_script_hosts",
            title: "Office suite launching script hosts or LOLBins",
            description: "A document macro or exploit in an office-suite application starts a shell, \
                          script host or system utility to run its payload (ISM-1667).",
            since: "1.0.0",
            default_state: RuleState::Enforce,
            kill_parent_eligible: true,
            chains: vec![chain(
                "office_to_script_hosts",
                OFFICE_SUITE,
                names(SCRIPT_HOSTS_AND_LOLBINS),
                Depth::AnyDescendant,
            )],
            exceptions: Vec::new(),
            except_children: &[],
            ism: &["ISM-1667"],
        },
        LibraryRule {
            id: "pdf_reader_children",
            title: "PDF reader launching any child process",
            description: "A malicious PDF exploits the reader and starts a process. Readers need no \
                          children except their own updater, which must carry a trusted signature \
                          and live where a standard user cannot write (ISM-1670). Pin a \
                          particular publisher with a policy `allow` entry that overrides this rule.",
            since: "1.0.0",
            default_state: RuleState::Enforce,
            kill_parent_eligible: true,
            chains: vec![chain(
                "pdf_reader_children",
                PDF_READERS,
                ImageMatch::names(["*"]),
                Depth::Immediate,
            )],
            exceptions: vec![pdf_reader_updater_exception()],
            except_children: &[],
            ism: &["ISM-1670"],
        },
        LibraryRule {
            id: "browser_to_script_hosts",
            title: "Browser launching script hosts",
            description: "A browser exploit or malicious download handler starts a script host. \
                          Extension native-messaging hosts started through `cmd /d /c` with \
                          their named pipes are excepted.",
            since: "1.0.0",
            default_state: RuleState::Enforce,
            kill_parent_eligible: false,
            chains: vec![chain(
                "browser_to_script_hosts",
                BROWSERS,
                names(SCRIPT_HOSTS),
                Depth::Immediate,
            )],
            exceptions: vec![native_messaging_exception()],
            except_children: &[],
            ism: &["ISM-1491"],
        },
        LibraryRule {
            id: "accessibility_backdoor",
            title: "Accessibility or logon binary launching a shell",
            description: "Replacing or debugging an accessibility tool gives a SYSTEM shell at the \
                          logon screen. Also caught when the shell has been copied over the tool \
                          (its original file name is still the shell's).",
            since: "1.0.0",
            default_state: RuleState::Enforce,
            kill_parent_eligible: false,
            chains: vec![
                chain(
                    "accessibility_backdoor",
                    ACCESSIBILITY_HOSTS,
                    names(&["cmd.exe", "powershell.exe", "pwsh.exe"]),
                    Depth::Immediate,
                ),
                chain(
                    "accessibility_backdoor/renamed_shell",
                    &["winlogon.exe"],
                    ImageMatch {
                        names: strs(ACCESSIBILITY_HOSTS),
                        original_filenames: strs(&["cmd.exe", "powershell.exe", "pwsh.dll"]),
                        ..ImageMatch::default()
                    },
                    Depth::Immediate,
                ),
            ],
            exceptions: Vec::new(),
            except_children: &[],
            ism: &["ISM-0846"],
        },
        LibraryRule {
            id: "lnk_msiexec_remote",
            title: "Shell-launched installer from a remote URL",
            description: "A shortcut (`.lnk`) opened in the shell runs `msiexec /i http…` to install \
                          a remote package.",
            since: "1.0.0",
            default_state: RuleState::Enforce,
            kill_parent_eligible: false,
            chains: vec![with_cmdline(
                chain(
                    "lnk_msiexec_remote",
                    &["explorer.exe"],
                    names(&["msiexec.exe"]),
                    Depth::Immediate,
                ),
                CmdlineMatch {
                    present: strs(&["i:http*", "i:\\\\*", "package:http*", "package:\\\\*"]),
                    ..CmdlineMatch::default()
                },
            )],
            exceptions: Vec::new(),
            except_children: &[],
            ism: &["ISM-1657"],
        },
        LibraryRule {
            id: "wmi_to_script_hosts",
            title: "WMI provider host launching script hosts",
            description: "`Win32_Process.Create` through WMI starts a script host out of the \
                          caller's process tree, locally or remotely.",
            since: "1.0.0",
            default_state: RuleState::Enforce,
            kill_parent_eligible: false,
            chains: vec![chain(
                "wmi_to_script_hosts",
                &["wmiprvse.exe"],
                names(SCRIPT_HOSTS),
                Depth::Immediate,
            )],
            exceptions: Vec::new(),
            except_children: &[],
            ism: &["ISM-1491"],
        },
        LibraryRule {
            id: "script_host_user_writable",
            title: "Script host launching a binary in a user-writable path",
            description: "A script run by mshta, wscript or cscript drops a payload in a \
                          user-writable directory and starts it.",
            since: "1.0.0",
            default_state: RuleState::Enforce,
            kill_parent_eligible: true,
            chains: vec![
                chain(
                    "script_host_user_writable",
                    &["mshta.exe", "wscript.exe", "cscript.exe"],
                    ImageMatch {
                        user_writable: Some(true),
                        ..ImageMatch::default()
                    },
                    Depth::Immediate,
                ),
                chain(
                    "script_host_user_writable/path",
                    &["mshta.exe", "wscript.exe", "cscript.exe"],
                    ImageMatch {
                        paths: strs(USER_WRITABLE_PATHS),
                        ..ImageMatch::default()
                    },
                    Depth::Immediate,
                ),
            ],
            // The path chain is a stand-in for an unknown writability fact;
            // a known one wins, so an ACL-protected path is not denied.
            exceptions: vec![ControlEntry::new(
                "script_host_user_writable/known_protected",
                EntryAction::Allow,
                ImageMatch {
                    user_writable: Some(false),
                    ..ImageMatch::default()
                },
            )],
            except_children: &[],
            ism: &["ISM-1657"],
        },
        LibraryRule {
            id: "service_encoded_script_hosts",
            title: "Service host launching an encoded PowerShell command",
            description: "A malicious service or scheduled task runs PowerShell with \
                          `-EncodedCommand` to hide its script.",
            since: "1.0.0",
            default_state: RuleState::Enforce,
            kill_parent_eligible: false,
            chains: vec![with_cmdline(
                chain(
                    "service_encoded_script_hosts",
                    &["services.exe", "svchost.exe"],
                    names(&["powershell.exe", "pwsh.exe", "powershell_ise.exe"]),
                    Depth::Immediate,
                ),
                CmdlineMatch {
                    present: strs(&["encodedcommand", "encodedarguments"]),
                    ..CmdlineMatch::default()
                },
            )],
            exceptions: Vec::new(),
            except_children: &[],
            ism: &["ISM-1491"],
        },
        LibraryRule {
            id: "lolbin_command_lines",
            title: "LOLBin download, decode or remote-script command lines",
            description: "System utilities used to fetch or decode payloads: `certutil -urlcache`, \
                          `-decode` or `-encode`, `mshta http…`, `rundll32 javascript:`, \
                          `regsvr32 /i:http…`. Any parent.",
            since: "1.0.0",
            default_state: RuleState::Enforce,
            kill_parent_eligible: false,
            chains: vec![
                with_cmdline(
                    ControlEntry::new(
                        "lolbin_command_lines/certutil",
                        EntryAction::Deny,
                        names(&["certutil.exe"]),
                    ),
                    CmdlineMatch {
                        present: strs(&["urlcache", "verifyctl", "decode", "decodehex", "encode"]),
                        ..CmdlineMatch::default()
                    },
                ),
                with_cmdline(
                    ControlEntry::new(
                        "lolbin_command_lines/mshta",
                        EntryAction::Deny,
                        names(&["mshta.exe"]),
                    ),
                    CmdlineMatch {
                        contains: strs(&["http:", "https:", "javascript:", "vbscript:"]),
                        ..CmdlineMatch::default()
                    },
                ),
                with_cmdline(
                    ControlEntry::new(
                        "lolbin_command_lines/rundll32",
                        EntryAction::Deny,
                        names(&["rundll32.exe"]),
                    ),
                    CmdlineMatch {
                        contains: strs(&["javascript:", "mshtml,runhtmlapplication"]),
                        ..CmdlineMatch::default()
                    },
                ),
                with_cmdline(
                    ControlEntry::new(
                        "lolbin_command_lines/regsvr32",
                        EntryAction::Deny,
                        names(&["regsvr32.exe"]),
                    ),
                    CmdlineMatch {
                        present: strs(&["i:http*", "i:\\\\*"]),
                        ..CmdlineMatch::default()
                    },
                ),
            ],
            exceptions: Vec::new(),
            except_children: &[],
            ism: &["ISM-1657"],
        },
    ]
}

/// The PDF-reader updater exception: a reader starting one of
/// [`PDF_READER_UPDATERS`] that carries a trusted signature (any
/// publisher; the library names none, `docs/NAMING.md`) and lives in a
/// location a standard user cannot write to. An unknown fact does not
/// match, so an updater whose signature or location is not known is
/// denied.
#[must_use]
pub fn pdf_reader_updater_exception() -> ControlEntry {
    ControlEntry {
        parent_match: Some(names(PDF_READERS)),
        ..ControlEntry::new(
            "pdf_reader_updater",
            EntryAction::Allow,
            ImageMatch {
                names: strs(PDF_READER_UPDATERS),
                publisher: Some("*".to_owned()),
                user_writable: Some(false),
                ..ImageMatch::default()
            },
        )
    }
}

/// The native-messaging exception: `cmd /d /c` starting an extension's
/// host with its standard streams on `\\.\pipe\….nativeMessaging…` pipes,
/// and running no script host.
#[must_use]
pub fn native_messaging_exception() -> ControlEntry {
    ControlEntry {
        cmdline_match: Some(CmdlineMatch {
            contains: strs(&[r"\\.\pipe\"]),
            regex: strs(&[r"(?i)\\\\\.\\pipe\\[^\s]*\.nativemessaging"]),
            args_in_order: strs(&["/d", "/c"]),
            runs_none_of: strs(SCRIPT_HOSTS),
            ..CmdlineMatch::default()
        }),
        through_shell: false,
        ..ControlEntry::new(
            "native_messaging_host",
            EntryAction::Allow,
            names(&["cmd.exe"]),
        )
    }
}

/// The library rule with `id`.
#[must_use]
pub fn library_rule(id: &str) -> Option<LibraryRule> {
    library_rules().into_iter().find(|r| r.id == id)
}

/// Compares two `MAJOR.MINOR.PATCH` versions. `None` if either does not parse.
#[must_use]
pub fn compare_versions(a: &str, b: &str) -> Option<core::cmp::Ordering> {
    fn parse(v: &str) -> Option<(u32, u32, u32)> {
        let mut it = v.trim().split('.').map(|p| p.parse::<u32>().ok());
        let r = (it.next()??, it.next()??, it.next()??);
        it.next().is_none().then_some(r)
    }
    Some(parse(a)?.cmp(&parse(b)?))
}
