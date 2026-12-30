"""Progress of a run, for a person watching it: so that a long scan never looks stuck.

Each step is shown once it is done, with its time. In a terminal (live), the step
under way is a last line rewritten in place, with its detail ("6 accepted so far")
and its elapsed time, refreshed every second. Elsewhere (a file, a pipe, a CI log),
a step that lasts longer than `keepalive` seconds gets a "still …" line, so that the
log never goes quiet for long.

A Progress object is the scanner's progress function: progress(step, detail). Lines
of several Progress objects that share a stream (a fleet run's systems, in parallel)
never interleave, given a shared lock.
"""

from __future__ import annotations

import shutil
import threading
import time
from collections.abc import Callable
from typing import TextIO

KEEPALIVE = 15.0   # seconds without a line, elsewhere than in a terminal
REFRESH = 1.0      # seconds between redraws of the live line


def elapsed(seconds: float) -> str:
    """"0.4 s", "22 s", "1 m 12 s"."""
    if seconds < 10:
        return f"{seconds:.1f} s"
    if seconds < 60:
        return f"{seconds:.0f} s"
    m, s = divmod(round(seconds), 60)
    return f"{m} m {s} s"


class Progress:
    def __init__(self, stream: TextIO, *, live: bool = False, quiet: bool = False,
                 colour: bool = False, prefix: str = "", indent: str = "  ",
                 clock: Callable[[], float] = time.monotonic, keepalive: float = KEEPALIVE,
                 lock: threading.Lock | None = None):
        self.stream, self.live, self.quiet, self.colour = stream, live and not quiet, quiet, colour
        self.prefix, self.indent = prefix, indent
        self.clock, self.keepalive = clock, keepalive
        self.lock = lock or threading.Lock()
        self.step: str | None = None
        self.detail = ""
        self.since = self.said = 0.0      # when the step started; when a line last said it
        self._drawn = False               # the live line is on screen
        self._stop = threading.Event()
        self._timer: threading.Thread | None = None

    # --- what the run reports ------------------------------------------------------

    def __call__(self, step: str, detail: str = "") -> None:
        """The run is at `step`, `detail` into it. A new step ends the one before."""
        if self.quiet:
            return
        with self.lock:
            now = self.clock()
            if step != self.step:
                self._end(now)
                self.step, self.since, self.said = step, now, now
            self.detail = detail
            if self.live:
                self._draw(now)

    def say(self, text: str, *, quiet_too: bool = False) -> None:
        """A line of its own (a target starts, a verdict). With quiet, only if quiet_too."""
        if self.quiet and not quiet_too:
            return
        with self.lock:
            self._end(self.clock())
            self._write(f"{self.prefix}{text}\n")

    def done(self) -> None:
        """The step under way is over."""
        with self.lock:
            self._end(self.clock())

    def tick(self) -> None:
        """What the timer does every second: redraw the live line with its time, or
        say that a long step is still going."""
        with self.lock:
            if self.step is None or self.quiet:
                return
            now = self.clock()
            if self.live:
                self._draw(now)
            elif now - self.said >= self.keepalive:
                self.said = now
                self._write(f"{self.prefix}{self.indent}still {self._what()} "
                            f"({elapsed(now - self.since)})\n")

    # --- the timer -----------------------------------------------------------------

    def __enter__(self) -> Progress:
        if not self.quiet:
            self._timer = threading.Thread(target=self._run, daemon=True)
            self._timer.start()
        return self

    def __exit__(self, exc_type, *exc) -> None:
        self._stop.set()
        if self._timer is not None:
            self._timer.join()
        if exc_type is None:
            self.done()
        else:
            self.abandon()

    def abandon(self) -> None:
        """The step under way did not finish (the scan failed): clear it, unmarked."""
        with self.lock:
            self.step, self.detail = None, ""
            if self._drawn:
                self._write("")

    def _run(self) -> None:
        while not self._stop.wait(REFRESH):
            self.tick()

    # --- output (called with the lock held) ----------------------------------------

    def _what(self) -> str:
        return f"{self.step}: {self.detail}" if self.detail else self.step

    def _dim(self, text: str) -> str:
        return f"\033[2m{text}\033[0m" if self.colour else text

    def _write(self, text: str) -> None:
        if self._drawn:
            self.stream.write("\r\033[K")
            self._drawn = False
        self.stream.write(text)
        self.stream.flush()

    def _draw(self, now: float) -> None:
        width = shutil.get_terminal_size((100, 20)).columns
        line = f"{self.prefix}{self.indent}… {self._what()}"
        took = f"  {elapsed(now - self.since)}"
        line = line[:max(10, width - len(took) - 1)]  # never wrap: \r redraws one line
        self.stream.write("\r\033[K" + line + self._dim(took))
        self.stream.flush()
        self._drawn = True

    def _end(self, now: float) -> None:
        if self.step is None:
            return
        mark = "✓" if self.live else "done"
        took = elapsed(now - self.since)
        step, self.step, self.detail = self.step, None, ""
        if not self.quiet:
            self._write(f"{self.prefix}{self.indent}{mark} {step:<44} {self._dim(took)}\n")
