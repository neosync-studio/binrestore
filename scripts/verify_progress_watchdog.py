"""In-process progress watchdog for decompilation.

Long runs feed a lightweight heartbeat from discovery, lifting, structuring
and emission. A monitor thread stops the whole process with exit code 124
and a clear [STALL] line when no heartbeat arrives for --stall-timeout
seconds. This covers a hung stage even while stdout is completely silent.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc
from binrestore.progress import (
    EXIT_STALLED, ProgressWatchdog, active, heartbeat,
)

OUT = ROOT / "out" / "verify" / "progress_watchdog"
SUFFIX = ".dll" if os.name == "nt" else ".so"
TARGET = OUT / ("progress_fixture" + SUFFIX)
SOURCE = OUT / "progress_fixture.c"
CASES = 1500


def build() -> None:
    """Compile a small helper plus a wide switch that takes real time."""
    OUT.mkdir(parents=True, exist_ok=True)
    body = ["#include <stdint.h>", "",
            "#if defined(_WIN32)",
            "#define BR_EXPORT __declspec(dllexport)",
            "#else",
            "#define BR_EXPORT __attribute__((visibility(\"default\")))",
            "#endif",
            "",
            "BR_EXPORT int small_add(int a, int b) { return a + b + 7; }",
            "",
            "BR_EXPORT int wide_switch(int v) {",
            "    switch (v) {"]
    for i in range(CASES):
        body.append(f"    case {i}: return {i % 89 + 3};")
    body.append("    default: return -1;")
    body.append("    }")
    body.append("}")
    body.append("")
    SOURCE.write_text("\n".join(body) + "\n", encoding="utf-8")
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc and os.name == "nt":
        cmd += ["-target", "x86_64-windows-gnu"]
    cmd += ["-O0", "-fPIC", "-shared", "-o", str(TARGET), str(SOURCE)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or proc.stdout or "compiler failed")


def run_cli(args: list) -> subprocess.CompletedProcess:
    """Run the production module entry point with the source tree."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=str(ROOT), env=env, capture_output=True, text=True,
                          errors="replace", timeout=120)


def read_json(path: Path) -> dict:
    """Load a JSON artifact, or return an empty mapping when absent."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def main() -> int:
    """Exercise the guard directly and through the production CLI."""
    checks = []
    OUT.mkdir(parents=True, exist_ok=True)
    if active() is not None:
        raise SystemExit("watchdog active before test start")
    heartbeat("noop")

    stall_report = OUT / "unit_stall.json"
    events = []
    t0 = time.monotonic()
    wd = ProgressWatchdog(0.15, report_path=str(stall_report), hard_exit=False,
                          on_stall=events.append)
    with wd:
        checks.append(("context manager publishes the active guard",
                       active() is wd))
        if os.name != "nt":
            live = {t.name for t in threading.enumerate()}
            checks.append(("POSIX watchdog arms SIGALRM without a thread",
                           "br-stall-watch" not in live))
        wd.beat("lift", "demo")
        deadline = time.monotonic() + 2.0
        while not events and time.monotonic() < deadline:
            time.sleep(0.01)
    unit_elapsed = time.monotonic() - t0
    checks.append(("a silent stage fires the stall callback", len(events) == 1))
    info = events[0] if events else {}
    checks.append(("unit stall carries stage, detail and exit code",
                   info.get("status") == "stalled"
                   and info.get("reason") == "no_progress"
                   and info.get("stage") == "lift"
                   and info.get("detail") == "demo"
                   and info.get("exit_code") == EXIT_STALLED))
    checks.append(("unit stall fires near the configured limit",
                   0.12 <= unit_elapsed < 1.0))
    disk = read_json(stall_report)
    checks.append(("unit stall report is written to disk",
                   disk.get("status") == "stalled"
                   and disk.get("reason") == "no_progress"
                   and disk.get("beats") == 1
                   and isinstance(disk.get("pid"), int)))
    checks.append(("context manager clears the active guard",
                   active() is None))

    resets = []
    wd2 = ProgressWatchdog(0.15, hard_exit=False, poll=0.01,
                           on_stall=resets.append)
    with wd2:
        for _ in range(8):
            wd2.beat("work", "beating")
            time.sleep(0.04)
    checks.append(("regular beats keep the guard from firing", not resets))
    checks.append(("beat count reflects progress", wd2.status()["beats"] == 8))

    stopped_events = []
    wd3 = ProgressWatchdog(0.12, hard_exit=False, on_stall=stopped_events.append)
    with wd3:
        wd3.beat("before-stop")
    time.sleep(0.25)
    checks.append(("stopping disarms the guard", not stopped_events))

    build()
    ok_report = OUT / "not_stalled.json"
    if ok_report.exists():
        ok_report.unlink()
    normal = run_cli(["dec", str(TARGET), "--func", "small_add",
                      "--stall-timeout", "30", "--stall-report", str(ok_report)])
    checks.append(("normal dec succeeds with the watchdog armed",
                   normal.returncode == 0 and "return" in normal.stdout))
    checks.append(("normal run prints no stall line",
                   "[STALL]" not in normal.stderr))
    checks.append(("normal run writes no stall report",
                   not ok_report.exists()))

    disabled = run_cli(["dec", str(TARGET), "--func", "small_add",
                        "--stall-timeout", "0"])
    checks.append(("zero stall timeout disables the guard",
                   disabled.returncode == 0 and "return" in disabled.stdout))

    invalid = run_cli(["dec", str(TARGET), "--func", "small_add",
                       "--stall-timeout", "-1"])
    checks.append(("negative stall timeout exits with usage error",
                   invalid.returncode == 2
                   and "stall-timeout must be zero or positive" in invalid.stderr))

    cli_report = OUT / "cli_stall.json"
    if cli_report.exists():
        cli_report.unlink()
    t0 = time.monotonic()
    stalled = run_cli(["dec", str(TARGET), "--all", "--timeout", "30",
                       "--stall-timeout", "1e-9",
                       "--stall-report", str(cli_report)])
    cli_elapsed = time.monotonic() - t0
    data = read_json(cli_report)
    checks.append(("CLI stall exits 124 immediately",
                   stalled.returncode == 124 and cli_elapsed < 10.0))
    checks.append(("CLI stall prints a clear [STALL] diagnostic",
                   "[STALL] no progress for" in stalled.stderr
                   and "stopping immediately" in stalled.stderr
                   and "exit 124" in stalled.stderr))
    checks.append(("CLI stall prints no traceback",
                   "Traceback" not in stalled.stderr))
    checks.append(("CLI stall report names the phase and reason",
                   data.get("status") == "stalled"
                   and data.get("reason") == "no_progress"
                   and data.get("exit_code") == 124
                   and bool(data.get("stage"))
                   and isinstance(data.get("pid"), int)))

    helped = run_cli(["dec", "--help"])
    checks.append(("dec --help documents --stall-timeout and exit 124",
                   helped.returncode == 0
                   and "--stall-timeout" in helped.stdout
                   and "--stall-report" in helped.stdout
                   and "124" in helped.stdout))

    failed = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print(("OK   " if ok else "FAIL ") + name)
    print("result: %d checks, %d failure(s)" % (len(checks), len(failed)))
    if failed:
        print("--- stalled stderr ---")
        print(stalled.stderr[-1500:])
        print("--- stalled report ---")
        print(data)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
