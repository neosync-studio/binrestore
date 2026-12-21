"""Run a long command under a heartbeat watchdog.

Every interval (ten minutes by default) the watchdog checks whether the child
is still alive and whether it wrote any bytes since the previous check. New
output raises an English popup, "Still running, please do not close.", and a
heartbeat line on stderr. A full interval with no output is treated as stuck:
the whole process tree is killed, a timeout line is printed, and the exit
status is 124. On Windows the popup is a message box; elsewhere notify-send or
zenity is used when available. --no-popup keeps CI and tests silent.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

DEFAULT_INTERVAL = 600.0
POPUP_MESSAGE = "Still running, please do not close."
POPUP_TITLE = "binrestore watchdog"
EXIT_TIMEOUT = 124

_popup_proc = None


def _popup(message: str, title: str) -> None:
    """Show a non-blocking desktop notification, in English."""
    global _popup_proc
    if _popup_proc is not None and _popup_proc.poll() is None:
        return
    if os.name == "nt":
        code = (
            "import ctypes; "
            "ctypes.windll.user32.MessageBoxW(0, %r, %r, 0x40 | 0x10000 | 0x40000)"
            % (message, title)
        )
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        _popup_proc = subprocess.Popen(
            [sys.executable, "-c", code],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
        )
        return
    notify = shutil.which("notify-send")
    if notify:
        _popup_proc = subprocess.Popen(
            [notify, title, message],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return
    zenity = shutil.which("zenity")
    if zenity:
        _popup_proc = subprocess.Popen(
            [zenity, "--info", "--title", title, "--text", message],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def _close_popup() -> None:
    """Close a popup whose 'still running' text may already be stale."""
    global _popup_proc
    proc = _popup_proc
    _popup_proc = None
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
        except OSError:
            pass


def _write_stream(dest, chunk: bytes) -> None:
    """Forward a child chunk to a binary or text stream."""
    buf = getattr(dest, "buffer", None)
    try:
        if buf is not None:
            buf.write(chunk)
            buf.flush()
        else:
            dest.write(chunk.decode("utf-8", "replace"))
            dest.flush()
    except (BrokenPipeError, OSError, ValueError):
        pass


def _pump(pipe, dest, counter: dict, lock: threading.Lock) -> None:
    """Copy one child pipe to the parent while counting its bytes."""
    try:
        while True:
            chunk = pipe.read(4096)
            if not chunk:
                break
            with lock:
                counter["bytes"] += len(chunk)
                counter["last"] = time.monotonic()
            _write_stream(dest, chunk)
    except (OSError, ValueError):
        pass
    finally:
        try:
            pipe.close()
        except OSError:
            pass


def _child_env() -> dict:
    """Inherit the environment and make our own output line-buffered."""
    env = dict(os.environ)
    env.setdefault("PYTHONUNBUFFERED", "1")
    return env


def _kill_tree(proc: subprocess.Popen) -> None:
    """Kill the child and every descendant, then reap it."""
    if proc.poll() is None:
        if os.name == "nt":
            try:
                subprocess.run(
                    ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                    capture_output=True,
                    timeout=30,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
        else:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                pass
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass


def _write_report(path: str | None, data: dict) -> None:
    """Write the structured outcome if a report path was requested."""
    if not path:
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8")


def _parse(argv: list) -> argparse.Namespace:
    """Parse options followed by -- and the command to run."""
    ap = argparse.ArgumentParser(
        description="Check a long command every interval; no output means stuck.")
    ap.add_argument("--interval", type=float, default=DEFAULT_INTERVAL,
                    help="seconds between checks (default: 600)")
    ap.add_argument("--no-popup", action="store_true",
                    help="print the heartbeat without opening a desktop popup")
    ap.add_argument("--stall-timeout", type=float, default=0.0,
                    help="seconds of complete output silence before the process "
                         "tree is killed immediately (0 = only check at each "
                         "--interval; default: 0)")
    ap.add_argument("--report", help="write a JSON result to this path")
    ap.add_argument("cmd", nargs=argparse.REMAINDER,
                    help="command to run, normally after --")
    ns = ap.parse_args(argv)
    if ns.cmd and ns.cmd[0] == "--":
        ns.cmd = ns.cmd[1:]
    if ns.interval <= 0 or ns.interval != ns.interval:
        ap.error("--interval must be a positive number")
    if ns.stall_timeout < 0 or ns.stall_timeout != ns.stall_timeout:
        ap.error("--stall-timeout must be zero or positive")
    if not ns.cmd:
        ap.error("missing command after --")
    return ns


def main(argv: list | None = None) -> int:
    """Run the command and monitor its liveness and output growth."""
    ns = _parse(sys.argv[1:] if argv is None else argv)
    kwargs = {}
    if os.name != "nt":
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(
        ns.cmd,
        stdin=None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        env=_child_env(),
        **kwargs,
    )
    start = time.monotonic()
    counter = {"bytes": 0, "last": start}
    lock = threading.Lock()
    threads = [
        threading.Thread(target=_pump, args=(proc.stdout, sys.stdout, counter, lock),
                         daemon=True),
        threading.Thread(target=_pump, args=(proc.stderr, sys.stderr, counter, lock),
                         daemon=True),
    ]
    for thread in threads:
        thread.start()
    next_check = start + ns.interval
    last_bytes = 0
    try:
        while True:
            rc = proc.poll()
            if rc is not None:
                break
            now = time.monotonic()
            if ns.stall_timeout > 0:
                with lock:
                    last_output = counter["last"]
                if now - last_output >= ns.stall_timeout:
                    _kill_tree(proc)
                    _close_popup()
                    elapsed = time.monotonic() - start
                    idle = now - last_output
                    sys.stderr.write(
                        "[WATCHDOG] stalled: no output for %.1fs (limit %.1fs, "
                        "pid %d, elapsed %.1fs); stopping immediately; "
                        "process tree killed\n"
                        % (idle, ns.stall_timeout, proc.pid, elapsed))
                    sys.stderr.flush()
                    _write_report(ns.report, {
                        "status": "timeout",
                        "reason": "stalled_no_output",
                        "phase": "watch",
                        "interval": ns.interval,
                        "stall_timeout": ns.stall_timeout,
                        "elapsed": round(elapsed, 3),
                        "idle": round(idle, 3),
                        "pid": proc.pid,
                        "stopped": True,
                    })
                    for thread in threads:
                        thread.join(timeout=2)
                    return EXIT_TIMEOUT
            if now < next_check:
                time.sleep(min(next_check - now,
                               0.05 if ns.stall_timeout > 0 else 0.1))
                continue
            with lock:
                total = counter["bytes"]
            elapsed = now - start
            if total > last_bytes:
                gained = total - last_bytes
                sys.stderr.write(
                    "[WATCHDOG] still running (elapsed %.1fs, output +%d bytes): %s\n"
                    % (elapsed, gained, POPUP_MESSAGE))
                sys.stderr.flush()
                if not ns.no_popup:
                    _popup(POPUP_MESSAGE, POPUP_TITLE)
                last_bytes = total
                next_check = now + ns.interval
                continue
            _kill_tree(proc)
            _close_popup()
            elapsed = time.monotonic() - start
            sys.stderr.write(
                "[WATCHDOG] timeout: no output for %.1fs (pid %d, elapsed %.1fs), "
                "treated as stuck; process tree killed\n"
                % (ns.interval, proc.pid, elapsed))
            sys.stderr.flush()
            _write_report(ns.report, {
                "status": "timeout",
                "reason": "no_output",
                "phase": "watch",
                "interval": ns.interval,
                "elapsed": round(elapsed, 3),
                "pid": proc.pid,
            })
            for thread in threads:
                thread.join(timeout=2)
            return EXIT_TIMEOUT
    except KeyboardInterrupt:
        _kill_tree(proc)
        _close_popup()
        for thread in threads:
            thread.join(timeout=2)
        return 130
    _close_popup()
    for thread in threads:
        thread.join(timeout=5)
    elapsed = time.monotonic() - start
    _write_report(ns.report, {
        "status": "ok",
        "returncode": rc,
        "interval": ns.interval,
        "elapsed": round(elapsed, 3),
        "pid": proc.pid,
    })
    return rc


if __name__ == "__main__":
    sys.exit(main())