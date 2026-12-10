//! Fuzzes the child-process command-line normaliser (#175). A command
//! line comes from whoever starts a process, so it is untrusted:
//! normalisation must not panic, must bound `cmd /c` nesting and segments,
//! and must give a lower-case canonical form equal to folding the canonical
//! form. Evaluating the shipped library against it must not panic either.
#![no_main]

use libfuzzer_sys::fuzz_target;
use palisade_policy::child_process::normalize::{MAX_NESTING, MAX_SEGMENTS};
use palisade_policy::child_process::{
    ChildProcessPolicy, ChildProcessSection, ImageFacts, LaunchCommandLine, LaunchRequest,
};

fuzz_target!(|data: &[u8]| {
    let Ok(line) = std::str::from_utf8(data) else {
        return;
    };
    let l = LaunchCommandLine::parse(line, None);
    assert!(l.tokens().len() <= line.len() + 1, "more tokens than bytes");
    let launches = l.launches();
    assert!(launches.len() <= 1 + MAX_SEGMENTS * (MAX_NESTING + 1) * MAX_SEGMENTS);
    for seg in launches {
        assert!(seg.segments().len() <= MAX_SEGMENTS);
        assert_eq!(seg.canonical_folded(), seg.canonical().to_lowercase());
    }
    let cmd = LaunchCommandLine::parse(line, Some("cmd.exe"));
    assert!(cmd.segments().len() <= MAX_SEGMENTS);

    if let Ok(policy) = ChildProcessPolicy::compile(&ChildProcessSection::default()) {
        let _ = policy.evaluate(&LaunchRequest {
            parent: ImageFacts::from_path(r"C:\Windows\explorer.exe"),
            child: ImageFacts::from_path(l.image_name()),
            command_line: Some(line.to_owned()),
            ..LaunchRequest::default()
        });
    }
});
