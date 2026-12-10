//! The standalone executor: runs attempts in the current user's session
//! with the standard library only.
//!
//! It cannot create the dedicated test account or launch with a filtered
//! token (that needs OS calls this crate does not make); the agent supplies
//! its own [`Executor`] for `run_as: test_account`. Run the standalone
//! binary from a standard (non-elevated) user session.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::plan::{Invocation, Plan, Privilege};
use crate::runner::{Executor, LaunchResult};

/// OS error codes that mean the OS refused to start the image because of
/// policy: access denied, invalid image hash, access disabled by policy and
/// system integrity policy violation.
pub const POLICY_DENIED_CODES: [i32; 4] = [5, 577, 1260, 4551];

/// Runs attempts as the current process user.
#[derive(Debug, Default)]
pub struct StdExecutor {
    work_dir: Option<PathBuf>,
}

impl StdExecutor {
    /// A new executor.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Expands `%NAME%` from the environment. Unknown names are left as they
/// are.
#[must_use]
pub fn expand_env(s: &str) -> String {
    expand_with(s, |k| std::env::var(k).ok())
}

fn expand_with(s: &str, get: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                match get(name) {
                    Some(v) => out.push_str(&v),
                    None => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// A plan path as a native path (backslashes become `/` off Windows, so the
/// executor is testable anywhere).
fn native(path: &str) -> PathBuf {
    let expanded = expand_env(path);
    if cfg!(windows) {
        PathBuf::from(expanded)
    } else {
        PathBuf::from(expanded.replace('\\', "/"))
    }
}

fn on_path(program: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|d| d.join(program).is_file())
}

impl Executor for StdExecutor {
    fn prepare(&mut self, plan: &Plan) -> Result<(), String> {
        if plan.work_dir.is_empty() {
            return Err("no work folder configured".into());
        }
        let dir = native(&plan.work_dir);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        self.work_dir = Some(dir);
        Ok(())
    }

    fn stage(
        &mut self,
        dir: &str,
        name: &str,
        bytes: &[u8],
        _who: Privilege,
    ) -> Result<String, String> {
        let d = native(dir);
        if !d.is_dir() {
            return Err(format!("{} is not a folder", d.display()));
        }
        let path = d.join(name);
        std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(format!("{}\\{name}", dir.trim_end_matches(['\\', '/'])))
    }

    fn launch(
        &mut self,
        invocation: &Invocation,
        env: &[(&str, &str)],
        _who: Privilege,
        timeout_ms: u64,
    ) -> LaunchResult {
        let program = native(&invocation.program);
        let mut cmd = Command::new(&program);
        cmd.args(invocation.args.iter().map(|a| expand_env(a)))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (k, v) in env {
            if *k == crate::artefact::TOKEN_FILE_ENV {
                cmd.env(k, native(v));
            } else {
                cmd.env(k, v);
            }
        }
        if let Some(dir) = &self.work_dir {
            cmd.current_dir(dir);
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return LaunchResult::NotFound,
            Err(e) => {
                let code = e.raw_os_error().unwrap_or(-1);
                return if POLICY_DENIED_CODES.contains(&code)
                    || e.kind() == std::io::ErrorKind::PermissionDenied
                {
                    LaunchResult::Denied(i64::from(code))
                } else {
                    LaunchResult::Failed(i64::from(code), e.to_string())
                };
            }
        };
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    return LaunchResult::Exited(i64::from(status.code().unwrap_or(-1)));
                }
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return LaunchResult::TimedOut;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(e) => {
                    return LaunchResult::Failed(
                        i64::from(e.raw_os_error().unwrap_or(-1)),
                        e.to_string(),
                    );
                }
            }
        }
    }

    fn program_present(&mut self, program: &str) -> bool {
        let p = native(program);
        if program.contains(['\\', '/']) {
            p.is_file()
        } else {
            on_path(program)
        }
    }

    fn read_token(&mut self, path: &str) -> Option<String> {
        std::fs::read_to_string(native(path)).ok()
    }

    fn remove(&mut self, path: &str) -> Result<(), String> {
        match std::fs::remove_file(native(path)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn exists(&mut self, path: &str) -> bool {
        native(path).exists()
    }

    fn pause(&mut self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }

    fn finish(&mut self) -> Result<(), Vec<String>> {
        // Remove the work folder only if it is empty: anything left is
        // reported as a leftover by the runner.
        if let Some(dir) = self.work_dir.take()
            && is_empty_dir(&dir)
        {
            std::fs::remove_dir(&dir).map_err(|e| vec![format!("{}: {e}", dir.display())])?;
        }
        Ok(())
    }
}

fn is_empty_dir(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|mut it| it.next().is_none())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::RunAs;

    #[test]
    fn expands_known_variables_only() {
        let get = |k: &str| (k == "WINDIR").then(|| r"C:\Windows".to_owned());
        assert_eq!(
            expand_with(r"%WINDIR%\System32\x.exe", get),
            r"C:\Windows\System32\x.exe"
        );
        assert_eq!(expand_with("%NOPE%\\a", get), "%NOPE%\\a");
        assert_eq!(expand_with("100% sure", get), "100% sure");
        assert_eq!(expand_with("%%", get), "%%");
        assert_eq!(expand_with("plain", get), "plain");
    }

    #[test]
    fn stages_reads_and_removes_files() {
        let base = std::env::temp_dir().join(format!("pal-harness-exec-{}", std::process::id()));
        let work = base.join("work");
        let work_s = work.to_string_lossy().into_owned();
        let mut e = StdExecutor::new();
        let plan = Plan {
            schema_version: 1,
            run_as: RunAs::CurrentUser,
            work_dir: work_s.clone(),
            attempts: vec![],
        };
        e.prepare(&plan).unwrap();
        let p = e
            .stage(&work_s, "t.txt", b"tok", Privilege::StandardUser)
            .unwrap();
        assert!(e.exists(&p));
        assert_eq!(e.read_token(&p).as_deref(), Some("tok"));
        e.remove(&p).unwrap();
        e.remove(&p).unwrap();
        assert!(!e.exists(&p));
        assert!(
            e.stage(
                &format!("{work_s}/missing"),
                "x",
                b"",
                Privilege::StandardUser
            )
            .is_err()
        );
        e.finish().unwrap();
        assert!(!work.exists());
        std::fs::remove_dir_all(&base).ok();

        let empty = Plan {
            work_dir: String::new(),
            ..plan
        };
        assert!(StdExecutor::new().prepare(&empty).is_err());
    }

    #[test]
    fn missing_programs_are_not_found() {
        let mut e = StdExecutor::new();
        let inv = Invocation {
            program: "pal-harness-no-such-program.exe".into(),
            args: vec![],
        };
        assert_eq!(
            e.launch(&inv, &[], Privilege::StandardUser, 100),
            LaunchResult::NotFound
        );
        assert!(!e.program_present("pal-harness-no-such-program.exe"));
        assert!(!e.program_present(r"C:\nope\none.exe"));
    }
}
