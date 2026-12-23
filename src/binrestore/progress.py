"""
binrestore.progress
===================
Cooperative progress watchdog for long-running commands.

Long jobs call heartbeat() whenever a meaningful unit of work completes:
one instruction batch, one basic block, one discovered function, one
decompilation phase. On POSIX main threads a SIGALRM interval timer watches
the last heartbeat without creating a background thread or a second malloc
arena, so tight memory limits are not consumed by the watchdog itself.
When no beat has arrived for the configured timeout, it prints a clear
diagnostic naming the phase and terminates the process with exit code 124.
This turns a silent hang into an immediate, attributable stop instead of
leaving the caller waiting forever.

When no watchdog is active heartbeat() is a cheap global check, so core
loops can call it without taking locks or formatting strings for a beat.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Optional

EXIT_STALLED = 124

_ACTIVE: Optional["ProgressWatchdog"] = None


def _write_report(path: Optional[str], data: dict) -> None:
    """Write the structured stall record when a report path is configured."""
    if not path:
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8")


class ProgressWatchdog:
    """Stop the process when no heartbeat arrives for timeout seconds.

    beat only updates in-memory state; a POSIX interval signal samples it
    on the main thread, with a background-thread fallback on other platforms.
    On stall the message is written to stderr before the report file and
    before the process exits, so both a terminal user and a CI artifact can
    see exactly where execution stopped.
    """

    def __init__(self, timeout: float, *, report_path: Optional[str] = None,
                 exit_code: int = EXIT_STALLED, poll: Optional[float] = None,
                 hard_exit: bool = True,
                 on_stall: Optional[Callable[[dict], None]] = None):
        if timeout <= 0 or timeout != timeout:
            raise ValueError("stall timeout must be a positive number")
        self.timeout = float(timeout)
        self.report_path = report_path
        self.exit_code = int(exit_code)
        self.hard_exit = hard_exit
        self.on_stall = on_stall
        if poll is None:
            poll = max(0.0005, min(0.05, self.timeout / 4.0))
        self.poll = float(poll)
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._signal_mode = False
        self._old_alarm = None
        self._started = 0.0
        self._last = 0.0
        self._stage = "startup"
        self._detail = ""
        self._beats = 0
        self._fired = False
        self._exited = False

    @staticmethod
    def _can_use_signal() -> bool:
        """True on POSIX main threads, where SIGALRM avoids a second arena."""
        return (hasattr(signal, "setitimer") and hasattr(signal, "SIGALRM")
                and threading.current_thread() is threading.main_thread())

    def start(self) -> "ProgressWatchdog":
        """Arm the monitor and make heartbeat() report to this instance."""
        global _ACTIVE
        now = time.monotonic()
        with self._lock:
            self._started = now
            self._last = now
            self._beats = 0
            self._fired = False
        _ACTIVE = self
        if self._can_use_signal():
            self._signal_mode = True
            self._old_alarm = signal.getsignal(signal.SIGALRM)
            signal.signal(signal.SIGALRM, self._on_alarm)
            signal.setitimer(signal.ITIMER_REAL, self.poll, self.poll)
        else:
            self._signal_mode = False
            self._thread = threading.Thread(
                target=self._monitor, name="br-stall-watch", daemon=True)
            self._thread.start()
        return self

    def _on_alarm(self, _signum, _frame) -> None:
        """SIGALRM handler: check silence without allocating a thread."""
        if self._fired:
            return
        now = time.monotonic()
        last = self._last
        if now - last < self.timeout:
            return
        self._fired = True
        self._fire(self._stage, self._detail, self._beats,
                   now - last, now - self._started, now)

    def beat(self, stage: Optional[str] = None,
             detail: Optional[str] = None) -> None:
        """Record forward progress, resetting the silence timer."""
        with self._lock:
            now = time.monotonic()
            self._last = now
            self._beats += 1
            if stage is not None:
                self._stage = stage
            if detail is not None:
                self._detail = detail

    def status(self) -> dict:
        """Return a snapshot of the monitor state for reports and tests."""
        with self._lock:
            return {
                "stage": self._stage,
                "detail": self._detail,
                "beats": self._beats,
                "fired": self._fired,
            }

    def stop(self) -> None:
        """Disarm the monitor and restore the signal or join its thread."""
        global _ACTIVE
        if _ACTIVE is self:
            _ACTIVE = None
        if self._signal_mode:
            signal.setitimer(signal.ITIMER_REAL, 0, 0)
            old = self._old_alarm
            if old is not None:
                signal.signal(signal.SIGALRM, old)
            self._old_alarm = None
            self._signal_mode = False
            return
        self._stop.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)
        self._thread = None

    def __enter__(self) -> "ProgressWatchdog":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    def _monitor(self) -> None:
        """Poll the heartbeat timestamp until stopped or stalled."""
        while not self._stop.wait(self.poll):
            now = time.monotonic()
            with self._lock:
                idle = now - self._last
                if idle < self.timeout or self._fired:
                    continue
                self._fired = True
                stage = self._stage
                detail = self._detail
                beats = self._beats
                elapsed = now - self._started
            self._fire(stage, detail, beats, idle, elapsed, now)
            return

    def _fire(self, stage: str, detail: str, beats: int, idle: float,
              elapsed: float, now: float) -> None:
        """Emit the stall diagnostic, write the report, and stop the process."""
        where = stage + (f" ({detail})" if detail else "")
        message = (
            "[STALL] no progress for %.3fs (limit %.6gs) during %s; "
            "stopping immediately (pid %d, exit %d, elapsed %.3fs, beats %d)\n"
            % (idle, self.timeout, where, os.getpid(), self.exit_code,
               elapsed, beats))
        try:
            sys.stderr.write(message)
            sys.stderr.flush()
        except (OSError, ValueError):
            try:
                os.write(2, message.encode("utf-8", "replace"))
            except OSError:
                pass
        info = {
            "status": "stalled",
            "reason": "no_progress",
            "stage": stage,
            "detail": detail,
            "idle": round(idle, 3),
            "timeout": self.timeout,
            "beats": beats,
            "elapsed": round(elapsed, 3),
            "pid": os.getpid(),
            "exit_code": self.exit_code,
        }
        try:
            _write_report(self.report_path, info)
        except OSError:
            pass
        callback = self.on_stall
        try:
            if callback is not None:
                callback(info)
        finally:
            if self.hard_exit:
                os._exit(self.exit_code)


def active() -> Optional[ProgressWatchdog]:
    """The watchdog currently armed for this process, if any."""
    return _ACTIVE


def heartbeat(stage: Optional[str] = None,
              detail: Optional[str] = None) -> None:
    """Tell the active watchdog that work is still advancing."""
    watcher = _ACTIVE
    if watcher is None:
        return
    watcher.beat(stage, detail)


def write_stall_report(path: Optional[str], data: dict) -> None:
    """Public helper for callers that want the same report format."""
    _write_report(path, data)