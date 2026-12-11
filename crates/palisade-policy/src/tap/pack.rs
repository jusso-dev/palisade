//! Built-in trusted-application protection content pack (#182).
//!
//! Protected applications are listed by the `OriginalFileName` their images
//! carry. Built-in definitions do not pin a publisher; deployments pin one
//! per definition (`ProtectedApp::publisher`), which only narrows them.

use super::model::{
    AppCategory, Exploitable, ProtectedApp, SubjectMatch, TapControl, TapException,
};

/// Version of the built-in content pack.
pub const TAP_PACK_VERSION: &str = "1.0.0";

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}

fn app(id: &str, category: AppCategory, role: &str, names: &[&str], enabled: bool) -> ProtectedApp {
    ProtectedApp {
        id: id.to_owned(),
        category,
        role: role.to_owned(),
        original_filenames: s(names),
        publisher: None,
        product: None,
        enabled,
    }
}

/// Built-in protected application definitions.
#[must_use]
pub fn builtin_protected_apps() -> Vec<ProtectedApp> {
    use AppCategory::{Browser, ContentHandler, MailClient, OfficeSuite, PdfReader};
    vec![
        app(
            "office_suite.word_processor",
            OfficeSuite,
            "word_processor",
            &["WINWORD.EXE"],
            true,
        ),
        app(
            "office_suite.spreadsheet",
            OfficeSuite,
            "spreadsheet",
            &["EXCEL.EXE"],
            true,
        ),
        app(
            "office_suite.presentation",
            OfficeSuite,
            "presentation",
            &["POWERPNT.EXE"],
            true,
        ),
        app(
            "office_suite.publisher",
            OfficeSuite,
            "publisher",
            &["MSPUB.EXE"],
            true,
        ),
        app(
            "office_suite.notebook",
            OfficeSuite,
            "notebook",
            &["ONENOTE.EXE", "ONENOTEM.EXE"],
            true,
        ),
        app(
            "office_suite.database",
            OfficeSuite,
            "database",
            &["MSACCESS.EXE"],
            true,
        ),
        app(
            "office_suite.diagram",
            OfficeSuite,
            "diagram",
            &["VISIO.EXE"],
            true,
        ),
        app(
            "mail_client.office_suite",
            MailClient,
            "mail_client",
            &["OUTLOOK.EXE"],
            true,
        ),
        app(
            "mail_client.gecko_family",
            MailClient,
            "mail_client",
            &["thunderbird.exe"],
            true,
        ),
        app(
            "browser.primary_engine_family",
            Browser,
            "browser",
            &[
                "chrome.exe",
                "msedge.exe",
                "brave.exe",
                "vivaldi.exe",
                "opera.exe",
            ],
            true,
        ),
        app(
            "browser.gecko_family",
            Browser,
            "browser",
            &["firefox.exe"],
            true,
        ),
        app(
            "browser.legacy_os",
            Browser,
            "legacy_os_browser",
            &["iexplore.exe"],
            true,
        ),
        app(
            "pdf_reader.common",
            PdfReader,
            "pdf_reader",
            &[
                "AcroRd32.exe",
                "Acrobat.exe",
                "FoxitPDFReader.exe",
                "SumatraPDF.exe",
            ],
            true,
        ),
        app(
            "content_handler.archive_tool",
            ContentHandler,
            "archive_tool",
            &["7zFM.exe", "WinRAR.exe"],
            false,
        ),
        app(
            "content_handler.media_player",
            ContentHandler,
            "media_player",
            &["vlc.exe", "wmplayer.exe"],
            false,
        ),
    ]
}

fn ex(id: &str, names: &[&str], note: &str) -> Exploitable {
    Exploitable {
        id: id.to_owned(),
        file_names: s(names),
        note: note.to_owned(),
    }
}

/// Built-in exploitables: shells, script hosts and system binaries that run
/// attacker-supplied code, blocked when launched from a protected application.
#[must_use]
pub fn builtin_exploitables() -> Vec<Exploitable> {
    vec![
        ex("cmd", &["cmd.exe"], "command interpreter"),
        ex("powershell", &["powershell.exe"], "PowerShell host"),
        ex("pwsh", &["pwsh.exe"], "PowerShell 7 host"),
        ex("powershell_ise", &["powershell_ise.exe"], "PowerShell ISE"),
        ex("wscript", &["wscript.exe"], "Windows Script Host"),
        ex("cscript", &["cscript.exe"], "Windows Script Host (console)"),
        ex("mshta", &["mshta.exe"], "HTML application host"),
        ex("rundll32", &["rundll32.exe"], "runs exported DLL functions"),
        ex(
            "regsvr32",
            &["regsvr32.exe"],
            "scriptlet registration (squiblydoo)",
        ),
        ex("certutil", &["certutil.exe"], "download and decode"),
        ex("bitsadmin", &["bitsadmin.exe"], "BITS admin CLI download"),
        ex("msbuild", &["MSBuild.exe"], "inline task execution"),
        ex(
            "installutil",
            &["InstallUtil.exe"],
            "installer class execution",
        ),
        ex("regasm", &["RegAsm.exe"], "assembly registration execution"),
        ex(
            "regsvcs",
            &["RegSvcs.exe"],
            "assembly registration execution",
        ),
        ex("wmic", &["wmic.exe"], "WMI command line, XSL execution"),
        ex("schtasks", &["schtasks.exe"], "scheduled task persistence"),
        ex("at", &["at.exe"], "legacy task scheduling"),
        ex("forfiles", &["forfiles.exe"], "indirect command execution"),
        ex(
            "msiexec",
            &["msiexec.exe"],
            "remote installer execution from content handlers",
        ),
        ex("hh", &["hh.exe"], "compiled HTML help"),
        ex(
            "control",
            &["control.exe"],
            "Control Panel applet (.cpl) loading",
        ),
        ex(
            "cmstp",
            &["CMSTP.EXE", "cmstp.exe"],
            "connection profile INF execution",
        ),
        ex("odbcconf", &["odbcconf.exe"], "REGSVR action DLL loading"),
        ex("msxsl", &["msxsl.exe"], "XSL script execution"),
        ex("mavinject", &["mavinject.exe"], "DLL injection helper"),
        ex("msdt", &["msdt.exe"], "diagnostics URL handler abuse"),
        ex("pcalua", &["pcalua.exe"], "indirect command execution"),
        ex(
            "scriptrunner",
            &["ScriptRunner.exe"],
            "indirect script execution",
        ),
        ex(
            "infdefaultinstall",
            &["InfDefaultInstall.exe"],
            "INF execution",
        ),
        ex(
            "presentationhost",
            &["PresentationHost.exe"],
            "XAML browser application host",
        ),
        ex("bash", &["bash.exe", "wsl.exe"], "Linux subsystem shell"),
        ex("curl", &["curl.exe"], "download tool"),
        ex("csc", &["csc.exe", "vbc.exe"], "on-the-fly compilation"),
        ex("ieexec", &["IEExec.exe"], "remote managed code execution"),
    ]
}

fn exc(
    id: &str,
    control: TapControl,
    categories: &[AppCategory],
    subject: SubjectMatch,
    comment: &str,
) -> TapException {
    TapException {
        id: id.to_owned(),
        control,
        categories: categories.to_vec(),
        app_ids: Vec::new(),
        subject,
        builtin: true,
        comment: comment.to_owned(),
    }
}

/// Built-in exceptions shipped with the pack.
#[must_use]
pub fn builtin_exceptions() -> Vec<TapException> {
    use AppCategory::{Browser, MailClient, OfficeSuite, PdfReader};
    let all_apps = [OfficeSuite, MailClient, Browser, PdfReader];
    vec![
        exc(
            "browser.native_messaging",
            TapControl::ChildProcess,
            &[Browser],
            SubjectMatch {
                file_names: s(&["cmd.exe"]),
                require_os_signed: true,
                command_line: s(&[r"*\\.\pipe\*nativeMessaging*"]),
                ..SubjectMatch::default()
            },
            "Browser extensions start native-messaging hosts through cmd with a named pipe.",
        ),
        exc(
            "browser.updater_and_crash_reporter",
            TapControl::ChildProcess,
            &[Browser],
            SubjectMatch {
                file_names: s(&["*update*.exe", "*crash*.exe", "*_handler.exe"]),
                same_publisher_as_app: true,
                ..SubjectMatch::default()
            },
            "The browser's own updater and crash reporter, signed by the browser's publisher.",
        ),
        exc(
            "office_suite.own_helpers",
            TapControl::ChildProcess,
            &[OfficeSuite, MailClient],
            SubjectMatch {
                same_publisher_as_app: true,
                same_product_as_app: true,
                ..SubjectMatch::default()
            },
            "The office suite's own helper processes, matched by publisher and product.",
        ),
        exc(
            "print_and_fax_helpers",
            TapControl::ChildProcess,
            &all_apps,
            SubjectMatch {
                file_names: s(&[
                    "splwow64.exe",
                    "PrintIsolationHost.exe",
                    "WFS.exe",
                    "fxscover.exe",
                ]),
                require_os_signed: true,
                ..SubjectMatch::default()
            },
            "OS print and fax helpers started when a document is printed or faxed.",
        ),
        exc(
            "pdf_reader.updater",
            TapControl::ChildProcess,
            &[PdfReader],
            SubjectMatch {
                file_names: s(&["*update*.exe", "armsvc.exe"]),
                same_publisher_as_app: true,
                ..SubjectMatch::default()
            },
            "The PDF reader's own updater, signed by the reader's publisher.",
        ),
        exc(
            "multi_process.own_children",
            TapControl::Injection,
            &all_apps,
            SubjectMatch {
                same_publisher_as_app: true,
                same_product_as_app: true,
                ..SubjectMatch::default()
            },
            "Multi-process applications prepare their own sandboxed child processes.",
        ),
    ]
}
