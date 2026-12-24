//! The OS tools that the agent runs itself.
//!
//! It asks one for the applied policies and another for the state of the
//! clock, several times a minute. Reporting each run would bury what people
//! run. Only the process ID the OS gave the agent for its own child counts, so
//! another program cannot hide behind the tool's name, and what a policy does
//! not allow is still reported.

use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::output::TelemetryEvent;
use super::tree::ProcInfo;
use palisade_core::platform::ProcessKey;

/// How long after its start a child's own start record can arrive.
const ARRIVES_WITHIN: Duration = Duration::from_secs(60);

/// Children whose start record has not arrived yet.
static STARTED: Mutex<Vec<(u32, Instant)>> = Mutex::new(Vec::new());

/// Records that the agent has just started the child with this process ID.
pub(crate) fn started(pid: u32) {
    let mut children = STARTED.lock().unwrap_or_else(PoisonError::into_inner);
    children.retain(|(_, at)| at.elapsed() < ARRIVES_WITHIN);
    children.push((pid, Instant::now()));
}

/// Whether `process` is a child [`started`] named, which counts once.
fn claim(process: &ProcInfo) -> bool {
    if process.parent_pid != std::process::id() {
        return false;
    }
    let mut children = STARTED.lock().unwrap_or_else(PoisonError::into_inner);
    let found = children
        .iter()
        .position(|(pid, at)| *pid == process.key.pid && at.elapsed() < ARRIVES_WITHIN);
    found.map(|i| children.swap_remove(i)).is_some()
}

/// Whether this is the console window host, which the OS starts for each tool.
fn is_console_host(process: &ProcInfo) -> bool {
    let path = process
        .image_path_normalised
        .as_deref()
        .unwrap_or(&process.image_path)
        .to_ascii_lowercase();
    path.ends_with(r"\windows\system32\conhost.exe")
}

/// The agent's own tools that are running.
#[derive(Debug, Default)]
pub(crate) struct OwnTools {
    running: Mutex<HashSet<ProcessKey>>,
}

impl OwnTools {
    /// Whether `event` is the start or the end of one.
    pub(crate) fn is_own(&self, event: &TelemetryEvent) -> bool {
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        match event {
            TelemetryEvent::ProcessStart { process, .. } => {
                let own = claim(process)
                    || (process.parent.is_some_and(|p| running.contains(&p))
                        && is_console_host(process));
                if own {
                    running.insert(process.key);
                }
                own
            }
            TelemetryEvent::ProcessStop { process, .. } => running.remove(&process.key),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use palisade_core::platform::UtcTime;

    use super::*;

    fn process(pid: u32, parent: u32, image: &str) -> ProcInfo {
        let key = ProcessKey {
            pid,
            created: UtcTime(i64::from(pid)),
        };
        ProcInfo::new(key, parent, image.into())
    }

    fn start(process: &ProcInfo) -> TelemetryEvent {
        TelemetryEvent::ProcessStart {
            process: Box::new(process.clone()),
            ancestry: Vec::new(),
        }
    }

    #[test]
    fn only_children_the_agent_started_itself_are_its_own() {
        const HOST: &str = r"\Device\HarddiskVolume3\Windows\System32\conhost.exe";
        let own = OwnTools::default();
        let me = std::process::id();
        let tool = process(4_000_001, me, r"C:\Windows\System32\tool.exe");
        // The same tool, run by somebody else or without the agent's knowledge.
        assert!(!own.is_own(&start(&tool)));
        started(tool.key.pid);
        let stranger = ProcInfo {
            parent_pid: me.wrapping_add(1),
            ..tool.clone()
        };
        assert!(!own.is_own(&start(&stranger)));
        assert!(own.is_own(&start(&tool)));
        // Its console host too, but nothing else it might start.
        let child = |image| ProcInfo {
            parent: Some(tool.key),
            ..process(4_000_002, tool.key.pid, image)
        };
        assert!(own.is_own(&start(&child(HOST))));
        assert!(!own.is_own(&start(&child(r"C:\Users\eve\conhost.exe"))));
        let stop = TelemetryEvent::ProcessStop {
            keyed: true,
            process: Box::new(tool.clone()),
        };
        assert!(own.is_own(&stop));
        // Once it ended, its process ID can be anybody's.
        assert!(!own.is_own(&stop));
        assert!(!own.is_own(&start(&tool)));
    }
}
