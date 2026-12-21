"""Watchdog heartbeat, stuck detection, exit codes and report output.

scripts/watchdog.py wraps a command. It checks every interval whether the
child is alive and whether its stdout/stderr grew since the previous check:
new output prints the English heartbeat line and raises a popup, no output for
a full interval kills the process tree and exits 124. These cases use short
intervals and --no-popup so the whole check stays silent and fast.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WATCHDOG = ROOT / "scripts" / "watchdog.py"
OUT = ROOT / "out" / "verify" / "watchdog"
MESSAGE = "Still running, please do not close."

CHATTY = (
    "import time\n"
    "for i in range(8):\n"
    "    print('tick', i, flush=True)\n"
    "    time.sleep(0.2)\n"
)
QUIET_AFTER_ONE = "import time; print('hello', flush=True); time.sleep(10)"
SILENT = "import time; time.sleep(10)"
EXIT7 = "import sys; sys.exit(7)"


def is_alive(pid: int) -> bool:
    """Return whether a process id still names a live, non-zombie process."""
    if os.name == "nt":
        proc = subprocess.run(
            ["tasklist", "/FI", "PID eq %d" % pid, "/NH"],
            capture_output=True, text=True, encoding="utf-8", errors="replace")
        return str(pid) in proc.stdout
    stat = Path("/proc/%d/stat" % pid)
    try:
        text = stat.read_text(encoding="utf-8", errors="replace")
        return text.rsplit(") ", 1)[1].split()[0] != "Z"
    except (OSError, IndexError):
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True


def run_watch(interval, code, report, extra=None):
    """Invoke the watchdog on a python child and return the process result."""
    cmd = [sys.executable, str(WATCHDOG), "--interval", str(interval),
           "--report", str(report)]
    if extra is None:
        cmd.append("--no-popup")
    else:
        cmd.extend(extra)
    cmd += ["--", sys.executable, "-u", "-c", code]
    return subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=30)


def read_report(path):
    """Load a JSON report, or return an empty dict when it was not written."""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def main() -> int:
    """Run the watchdog checks and print a result line."""
    OUT.mkdir(parents=True, exist_ok=True)
    checks = []

    chat_report = OUT / "chat.json"
    chat = run_watch(0.4, CHATTY, chat_report)
    data = read_report(chat_report)
    checks.append(("chatty child exits with its own status", chat.returncode == 0))
    checks.append(("child output is forwarded", "tick 7" in chat.stdout))
    checks.append(("new output prints the English heartbeat", MESSAGE in chat.stderr))
    checks.append(("heartbeat waits for an interval",
                   "[WATCHDOG] still running" in chat.stderr))
    checks.append(("chatty report is ok with returncode",
                   data.get("status") == "ok" and data.get("returncode") == 0))

    quiet_report = OUT / "quiet.json"
    quiet = run_watch(0.4, QUIET_AFTER_ONE, quiet_report)
    quiet_data = read_report(quiet_report)
    checks.append(("output at first check prints the heartbeat",
                   MESSAGE in quiet.stderr))
    checks.append(("silence after that is a timeout", quiet.returncode == 124))
    checks.append(("quiet timeout names no_output",
                   quiet_data.get("status") == "timeout"
                   and quiet_data.get("reason") == "no_output"
                   and quiet_data.get("phase") == "watch"))

    silent_report = OUT / "silent.json"
    silent = run_watch(0.3, SILENT, silent_report)
    silent_data = read_report(silent_report)
    checks.append(("never-silent child is killed as stuck", silent.returncode == 124))
    checks.append(("silent timeout says no output for the interval",
                   "no output for 0.3s" in silent.stderr
                   and "treated as stuck" in silent.stderr))
    checks.append(("silent timeout reports elapsed and pid",
                   silent_data.get("elapsed", 0) >= 0.3
                   and isinstance(silent_data.get("pid"), int)))

    fast_report = OUT / "fast_stall.json"
    fast_start = time.monotonic()
    fast = run_watch(10.0, SILENT, fast_report,
                     extra=["--no-popup", "--stall-timeout", "0.3"])
    fast_elapsed = time.monotonic() - fast_start
    fast_data = read_report(fast_report)
    checks.append(("stall timeout stops long before the heartbeat interval",
                   fast.returncode == 124 and fast_elapsed < 3.0))
    checks.append(("immediate stall message names both limits",
                   "[WATCHDOG] stalled" in fast.stderr
                   and "stopping immediately" in fast.stderr
                   and "limit 0.3s" in fast.stderr))
    checks.append(("stall report has its own reason and stopped flag",
                   fast_data.get("status") == "timeout"
                   and fast_data.get("reason") == "stalled_no_output"
                   and fast_data.get("stopped") is True
                   and fast_data.get("stall_timeout") == 0.3))

    quiet_after_stall = run_watch(
        10.0, QUIET_AFTER_ONE, OUT / "quiet_stall.json",
        extra=["--no-popup", "--stall-timeout", "0.3"])
    checks.append(("stall countdown starts after last output",
                   quiet_after_stall.returncode == 124
                   and "[WATCHDOG] stalled" in quiet_after_stall.stderr))

    reset_report = OUT / "reset.json"
    reset = run_watch(10.0, CHATTY, reset_report,
                      extra=["--no-popup", "--stall-timeout", "0.5"])
    reset_data = read_report(reset_report)
    checks.append(("new output keeps resetting the stall countdown",
                   reset.returncode == 0 and "tick 7" in reset.stdout
                   and reset_data.get("status") == "ok"))

    bad_stall = subprocess.run(
        [sys.executable, str(WATCHDOG), "--stall-timeout", "-1", "--no-popup",
         "--", sys.executable, "-c", "pass"],
        cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=30)
    checks.append(("negative stall timeout is rejected", bad_stall.returncode == 2
                   and "zero or positive" in bad_stall.stderr))

    pidfile = OUT / "grandchild.pid"
    if pidfile.exists():
        pidfile.unlink()
    tree_code = (
        "import subprocess, sys, time\n"
        "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'])\n"
        "open(%r, 'w').write(str(c.pid))\n"
        "time.sleep(15)\n" % str(pidfile)
    )
    tree_report = OUT / "tree.json"
    tree = run_watch(0.5, tree_code, tree_report)
    checks.append(("stuck child with a grandchild times out",
                   tree.returncode == 124))
    grandchild = None
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        try:
            grandchild = int(pidfile.read_text(encoding="utf-8").strip())
            break
        except (OSError, ValueError):
            time.sleep(0.05)
    checks.append(("stuck child started a grandchild", grandchild is not None))
    gone = False
    if grandchild is not None:
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if not is_alive(grandchild):
                gone = True
                break
            time.sleep(0.1)
    checks.append(("stuck kill takes the whole process tree", gone))
    tree_data = read_report(tree_report)
    checks.append(("tree timeout report names no_output",
                   tree_data.get("status") == "timeout"
                   and tree_data.get("reason") == "no_output"))

    exit_report = OUT / "exit7.json"
    exited = run_watch(10.0, EXIT7, exit_report)
    exit_data = read_report(exit_report)
    checks.append(("child exit status is returned", exited.returncode == 7))
    checks.append(("early exit does not wait for the interval",
                   exit_data.get("elapsed", 99) < 5.0))
    checks.append(("early exit report is ok with returncode 7",
                   exit_data.get("status") == "ok"
                   and exit_data.get("returncode") == 7))

    bad = subprocess.run(
        [sys.executable, str(WATCHDOG), "--interval", "0", "--no-popup",
         "--", sys.executable, "-c", "pass"],
        cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=30)
    checks.append(("zero interval is rejected", bad.returncode == 2
                   and "positive number" in bad.stderr))

    helped = subprocess.run(
        [sys.executable, str(WATCHDOG), "--help"],
        cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=30)
    checks.append(("default interval is ten minutes",
                   helped.returncode == 0 and "default: 600" in helped.stdout))

    failed = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print(("OK   " if ok else "FAIL ") + name)
    print("result: %d checks, %d failure(s)" % (len(checks), len(failed)))
    if failed:
        print("--- chat stderr ---")
        print(chat.stderr[-1500:])
        print("--- quiet stderr ---")
        print(quiet.stderr[-1500:])
        print("--- silent stderr ---")
        print(silent.stderr[-1500:])
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())