#!/usr/bin/env python3
"""Run the opt-in #63 sustained load trial on macOS or Linux."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

TEST = "comms::tests::event_load::sustained_event_load"
ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=600, help="offer window (1–600 seconds)")
    options = parser.parse_args()
    if not 1 <= options.seconds <= 600:
        parser.error("--seconds must be between 1 and 600")
    if sys.platform not in ("darwin", "linux"):
        sys.exit("CPU/RSS accounting in this runner supports macOS and Linux")
    # 128 MiB segment cap, with room for spool metadata and enrolment files.
    with tempfile.TemporaryDirectory(prefix="palisade-load-") as trial:
        build_env = dict(os.environ, CARGO_PROFILE_RELEASE_LTO="false")
        build = subprocess.run(
            ["cargo", "test", "--locked", "--offline", "--release", "-j", "4",
             "-p", "palisade-agent", "--lib", "--no-run", "--message-format=json-render-diagnostics"],
            cwd=ROOT, env=build_env, stdout=subprocess.PIPE, text=True, check=True,
        )
        binaries = [
            msg["executable"] for msg in map(json.loads, build.stdout.splitlines())
            if msg.get("reason") == "compiler-artifact" and msg.get("executable")
            and msg["target"]["name"] == "palisade_agent" and msg["profile"]["test"]
        ]
        binary, = binaries
        if shutil.disk_usage(trial).free < 256 * 2**20:
            sys.exit("load trial needs 256 MiB free after compilation")
        args = [binary, "--exact", TEST, "--ignored"]
        listing = subprocess.check_output([*args, "--list"], text=True)
        if f"{TEST}: test" not in listing:
            sys.exit(f"missing test {TEST}")
        # wait4 attributes usage to the test binary alone, excluding cargo.
        started = time.monotonic()
        trial_env = dict(os.environ, PALISADE_LOAD_DIR=trial, PALISADE_LOAD_SECONDS=str(options.seconds))
        with subprocess.Popen([*args, "--nocapture"], env=trial_env) as proc:
            _, status, usage = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
        wall = time.monotonic() - started
        cpu = usage.ru_utime + usage.ru_stime
        rss_bytes = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
        print(f"fixture_wall_s={wall:.3f} user_cpu_s={usage.ru_utime:.3f} "
              f"system_cpu_s={usage.ru_stime:.3f} avg_cpu_one_core_pct={100*cpu/wall:.2f} "
              f"peak_rss_bytes={rss_bytes}", flush=True)
        return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
