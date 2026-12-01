"""Measure document launches during a fresh native agent inventory on a disposable Windows host."""

import argparse
from contextlib import closing
import ctypes as ct
from ctypes import wintypes as wt
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import tempfile
import time


class ProcessMemory(ct.Structure):
    _fields_ = [("cb", wt.DWORD), ("page_faults", wt.DWORD),
                ("peak_working_set", ct.c_size_t), ("working_set", ct.c_size_t),
                ("other_counters", ct.c_size_t * 6)]


class LastInput(ct.Structure):
    _fields_ = [("cbSize", wt.UINT), ("dwTime", wt.DWORD)]


def checked(result):
    if not result:
        raise ct.WinError(ct.get_last_error())
    return result


class Windows:
    def __init__(self):
        self.kernel = ct.WinDLL("kernel32", use_last_error=True)
        self.user = ct.WinDLL("user32", use_last_error=True)
        self.kernel.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
        self.kernel.OpenProcess.restype = wt.HANDLE
        self.kernel.GetProcessTimes.argtypes = [wt.HANDLE] + [ct.POINTER(wt.FILETIME)] * 4
        self.kernel.K32GetProcessMemoryInfo.argtypes = [wt.HANDLE, ct.POINTER(ProcessMemory), wt.DWORD]
        self.kernel.CloseHandle.argtypes = [wt.HANDLE]
        self.kernel.GetTickCount.restype = wt.DWORD
        freq = ct.c_longlong()
        checked(self.kernel.QueryPerformanceFrequency(ct.byref(freq)))
        self.frequency = freq.value

    def ticks(self):
        ticks = ct.c_longlong()
        checked(self.kernel.QueryPerformanceCounter(ct.byref(ticks)))
        return ticks.value

    def session(self):
        session = wt.DWORD()
        checked(self.kernel.ProcessIdToSessionId(os.getpid(), ct.byref(session)))
        return session.value

    def idle_ms(self):
        state = LastInput(ct.sizeof(LastInput), 0)
        checked(self.user.GetLastInputInfo(ct.byref(state)))
        return (self.kernel.GetTickCount() - state.dwTime) & 0xffffffff

    def sample(self, pid):
        # PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, for this child only.
        handle = wt.HANDLE(checked(self.kernel.OpenProcess(0x0410, False, pid)))
        try:
            counters = [wt.FILETIME() for _ in range(4)]
            checked(self.kernel.GetProcessTimes(handle, *(ct.byref(v) for v in counters)))
            memory = ProcessMemory()
            memory.cb = ct.sizeof(memory)
            checked(self.kernel.K32GetProcessMemoryInfo(handle, ct.byref(memory), memory.cb))
            cpu = sum((v.dwHighDateTime << 32) | v.dwLowDateTime for v in counters[2:])
            return {"clock_ns": time.perf_counter_ns(), "cpu_100ns": cpu, "rss_bytes": memory.working_set}
        finally:
            self.kernel.CloseHandle(handle)


def percentile(values, p):
    ordered = sorted(values)
    return ordered[math.ceil(len(ordered) * p / 100) - 1]


def compare(before, active, after):
    reference = before + after
    if not before or len(before) != len(after) or len(reference) != len(active) or min(reference + active) <= 0:
        raise ValueError("incomplete or invalid baseline and active launch samples")
    result = {}
    for p in (50, 95):
        base, measured = percentile(reference, p), percentile(active, p)
        result[f"p{p}"] = {"before_us": percentile(before, p), "after_us": percentile(after, p),
                           "baseline_us": base, "active_us": measured,
                           "increase_pct": 100 * (measured - base) / base,
                           "under_10_percent": 10 * measured < 11 * base}
    return result


def resources(samples, processors):
    start, end = samples[0], samples[-1]
    wall = end["clock_ns"] - start["clock_ns"]
    cpu_ns = (end["cpu_100ns"] - start["cpu_100ns"]) * 100
    if processors < 1 or wall <= 0 or cpu_ns < 0:
        raise ValueError("invalid process counter interval")
    return {"sampled_seconds": wall / 1e9, "normalized_mean_cpu_pct": 100 * cpu_ns / (wall * processors),
            "p99_working_set_bytes": percentile([s["rss_bytes"] for s in samples], 99)}


def initial_scans(path):
    """Only fresh initial checkpoints with observed candidate files count."""
    if not path.is_file():
        return {}
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='positions'").fetchone():
            return {}
        rows = db.execute("""SELECT hex(volume), checkpoint FROM positions AS p
                              WHERE checkpoint IS NOT NULL AND EXISTS
                              (SELECT 1 FROM files WHERE volume=p.volume)""")
        scans = {}
        for volume, checkpoint in rows:
            record = json.loads(checkpoint)
            if record["reconcile"] is False:
                scans[volume] = record["files_seen"]
        return scans


def launch(api, powershell, document, interactive):
    script = Path(__file__).with_name("foreground-document.ps1")
    cmd = [str(powershell), "-NoProfile", "-NonInteractive", "-STA", "-File", str(script),
           "-Document", str(document)]
    if not interactive:
        cmd.append("-Headless")
    start = api.ticks()
    child = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=True)
    ready = int(child.stdout.strip())
    if not start < ready <= api.ticks():
        raise ValueError("child returned an invalid performance-counter timestamp")
    return (ready - start) * 1_000_000 // api.frequency


def stop_agent(agent):
    if agent.poll() is not None:
        raise RuntimeError(f"agent exited before shutdown ({agent.returncode})")
    # The child has its own console. The detached helper attaches to that console
    # before signalling, so the benchmark and the operator do not receive Ctrl-C.
    stop = """import ctypes,sys
k=ctypes.WinDLL('kernel32',use_last_error=True)
if not (k.AttachConsole(int(sys.argv[1])) and k.SetConsoleCtrlHandler(None,True)
        and k.GenerateConsoleCtrlEvent(0,0)):
    raise ctypes.WinError(ctypes.get_last_error())
"""
    try:
        subprocess.run([sys.executable, "-I", "-c", stop, str(agent.pid)], check=True,
                       timeout=10, creationflags=subprocess.DETACHED_PROCESS)
        if agent.wait(timeout=40) != 0:
            raise RuntimeError(f"agent shutdown failed ({agent.returncode})")
    finally:
        if agent.poll() is None:
            agent.kill()
            agent.wait(timeout=10)


def measure(args, report):
    if os.name != "nt" or not args.disposable or not ct.windll.shell32.IsUserAnAdmin():
        raise ValueError("run as administrator on a disposable Windows host with --disposable")
    api = Windows()
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    probe = subprocess.run([str(powershell), "-NoProfile", "-NonInteractive", "-Command",
                            "if (Get-Process palisade-agent -ErrorAction SilentlyContinue) { exit 23 }"],
                           timeout=15)
    if probe.returncode == 23:
        raise RuntimeError("another agent is running on the reference host")
    probe.check_returncode()
    interactive = args.mode == "interactive"
    session = api.session()
    if interactive and session == 0:
        raise ValueError("interactive measurements require a logged-on desktop session")
    processors = os.cpu_count()
    report.update(os=platform.platform(), windows_build=sys.getwindowsversion().build,
                  architecture=platform.machine(), processor=platform.processor(),
                  session=session, logical_processors=processors,
                  agent_sha256=hashlib.sha256(args.agent.read_bytes()).hexdigest())
    with tempfile.TemporaryDirectory(prefix="palisade-foreground-") as temp:
        work = Path(temp)
        document = work / "document.txt"
        document.write_text("Quarterly operations report.\n" * 8000, encoding="utf-8")
        report["document_sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        config = work / "agent.toml"
        config.write_text("", encoding="utf-8")
        db = work / "data/inventory/inventory.sqlite3"
        batches = report["launch_us"]
        last_launch = 0.0

        def batch(key, count):
            nonlocal last_launch
            for _ in range(count):
                delay = last_launch + 1.0 - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
                if interactive:
                    idle = api.idle_ms()
                    report["desktop_idle_at_launch_ms"][key].append(idle)
                    if idle > 30_000:
                        raise RuntimeError("interactive desktop had no recent input at launch")
                last_launch = time.monotonic()
                batches[key].append(launch(api, powershell, document, interactive))

        # Warm the same document, executable and application runtime before timed trials.
        launch(api, powershell, document, interactive)
        batch("before", args.samples // 2)
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PALISADE_")}
        env["PALISADE_DATA_DIR"] = str(work / "data")
        startup = subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = subprocess.SW_HIDE
        agent = subprocess.Popen([str(args.agent.resolve()), "--console", "--config", str(config)],
                                 env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, startupinfo=startup,
                                 creationflags=subprocess.CREATE_NEW_CONSOLE)
        try:
            deadline = time.monotonic() + 180
            while not (overlap := initial_scans(db)):
                if agent.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("no initial inventory checkpoint with observed files")
                time.sleep(0.25)
            report["initial_scan_start"] = overlap
            if interactive:
                print("Initial scan observed. Use the desktop during the active launch trials.", flush=True)
                deadline = time.monotonic() + 90
                while api.idle_ms() > 30_000 and time.monotonic() < deadline:
                    time.sleep(0.2)
            same_volume = set(overlap)
            samples = report["agent_samples"]
            samples.append(api.sample(agent.pid))
            for _ in range(args.samples):
                batch("active", 1)
                samples.append(api.sample(agent.pid))
                overlap = initial_scans(db)
                same_volume.intersection_update(overlap)
                if not same_volume:
                    raise RuntimeError("initial scan ended before all foreground trials completed")
            report["initial_scan_end"] = overlap
        finally:
            measuring_error = sys.exc_info()[0] is not None
            try:
                stop_agent(agent)
            except Exception as err:
                if not measuring_error:
                    raise
                report["shutdown_error"] = str(err)
            if len(report["agent_samples"]) >= 2:
                report["short_interval_resources"] = resources(report["agent_samples"], processors)
        batch("after", args.samples // 2)
        report["comparison"] = compare(batches["before"], batches["active"], batches["after"])
        if not all(row["under_10_percent"] for row in report["comparison"].values()):
            raise RuntimeError("foreground p50 or p95 increased by at least 10%")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--mode", choices=("headless-smoke", "interactive"), required=True)
    parser.add_argument("--samples", type=int, default=40, help="even number of active launches (minimum 20)")
    parser.add_argument("--disposable", action="store_true")
    args = parser.parse_args()
    if args.samples < 20 or args.samples % 2:
        parser.error("--samples must be even and at least 20")
    report = {"mode": args.mode, "status": "failed", "launch_us": {"before": [], "active": [], "after": []},
              "agent_samples": [], "desktop_idle_at_launch_ms": {"before": [], "active": [], "after": []},
              "min_launch_interval_seconds": 1, "requested_active_samples": args.samples, "run_id": os.environ.get("GITHUB_RUN_ID"),
              "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"), "workflow_sha": os.environ.get("GITHUB_SHA"),
              "collector_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "workload_sha256": hashlib.sha256(Path(__file__).with_name("foreground-document.ps1").read_bytes()).hexdigest()}
    try:
        measure(args, report)
        report["status"] = "passed"
    except (Exception, KeyboardInterrupt) as err:
        report["error"] = str(err) or type(err).__name__
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    raw = json.dumps(report, separators=(",", ":"))
    print(raw, flush=True)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as output:
            output.write(f"### Windows foreground {args.mode} ({report['status']})\n\n```json\n{raw}\n```\n")
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
