"""Where the reports of a run go, and what the person running it sees. Shared by
tlsscan and the tools built on it.

A run always writes its reports to files: `--html [FILE]` and `--json [FILE]`, under
a default name when FILE is left out, and both reports when neither option is given.
A default name is never reused: an existing file stops the run before anything is
sent. "-" writes that one report to stdout. Otherwise stdout is the run's own: its
progress, then a summary of the result and the paths of the reports. When a report
goes to stdout, the progress and the summary go to stderr instead, so that they
never mix with it.
"""

from __future__ import annotations

import os
import re
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TextIO

from .progress import elapsed

STDOUT = "-"
DEFAULT = ""       # the value of --html and --json given without a FILE
FORMATS = ("html", "json")


class OutputError(Exception):
    """The reports cannot go where asked (a usage error: exit 3)."""


@dataclass(frozen=True)
class Report:
    fmt: str           # html | json
    path: str          # STDOUT, or a file name


def default_stem(tool: str, where: str, started: datetime) -> str:
    """tlsscan-HOST-PORT-20261230T101502Z, with `where` ("HOST-PORT", or what stands
    for it) reduced to letters, digits, dots, dashes and underscores."""
    where = re.sub(r"[^A-Za-z0-9._-]", "_", where)
    return f"{tool}-{where}-{started:%Y%m%dT%H%M%SZ}"


def plan_reports(html: str | None, json: str | None, stem: str) -> list[Report]:
    """The reports to write, given --html and --json (None: not given; DEFAULT: given
    without a name), checked before anything is sent. Both when neither is given:
    naming one writes only that one."""
    asked = {fmt: arg for fmt, arg in (("html", html), ("json", json)) if arg is not None}
    if not asked:
        asked = {"html": DEFAULT, "json": DEFAULT}
    reports = [Report(fmt, arg or f"{stem}.{fmt}") for fmt, arg in asked.items()]
    errors = []
    if sum(r.path == STDOUT for r in reports) > 1:
        errors.append("only one report can go to stdout (-)")
    for r in reports:
        if r.path == STDOUT:
            continue
        p = Path(r.path)
        if not asked[r.fmt] and p.exists():
            errors.append(f"--{r.fmt}: {p} exists already: a default name is never reused; "
                          "retry in a second, or name the file")
        elif p.is_dir():
            errors.append(f"--{r.fmt}: {p} is a directory: name the report file")
    if len({r.path for r in reports}) < len(reports):
        errors.append("--html and --json name the same file")
    if errors:
        raise OutputError("; ".join(errors))
    return reports


def console(reports: list[Report]) -> TextIO:
    """Where the progress and the summary go: stdout, unless a report does."""
    return sys.stderr if any(r.path == STDOUT for r in reports) else sys.stdout


def use_colour(no_color: bool, stream: TextIO) -> bool:
    return not no_color and stream.isatty() and "NO_COLOR" not in os.environ


def _umask() -> int:
    """The process's umask (read once: setting it to read it is not thread-safe, and a
    fleet run writes from several threads)."""
    mask = os.umask(0o022)
    os.umask(mask)
    return mask


_UMASK = _umask()


def write_atomic(path: Path, text: str) -> None:
    """Write through a temporary file in the same directory, then rename: a reader
    never sees a half-written report. The temporary file has a random name and is
    created exclusively (mkstemp), so a link planted in a directory others can write
    to is never followed; the rename replaces a link at `path`, never its target. The
    report gets the permissions any new file would (0666 less the umask)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            if hasattr(os, "fchmod"):     # not on Windows before Python 3.13
                os.fchmod(f.fileno(), 0o666 & ~_UMASK)
            f.write(text)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def write_reports(reports: list[Report], render: dict[str, Callable[[], str]]) -> list[str]:
    """Write each report (render[fmt]() gives its text); the paths of the files
    written. OutputError if one cannot be written."""
    written = []
    for r in reports:
        text = render[r.fmt]()
        if r.path == STDOUT:
            sys.stdout.write(text if text.endswith("\n") else text + "\n")
            sys.stdout.flush()
            continue
        try:
            write_atomic(Path(r.path), text)
        except OSError as e:
            raise OutputError(f"cannot write {r.path}: {e.strerror or e}") from e
        written.append(str(Path(r.path).resolve()))
    return written


def finish(out: TextIO, summary: str, written: list[str], seconds: float, *,
           quiet: bool) -> None:
    """After the reports are written: the summary, the run's time, where they are."""
    print(("" if quiet else "\n") + summary, file=out)
    print(f"\nDone in {elapsed(seconds)}.", file=out)
    for path in written:
        print(f"Report: {path}", file=out)
    out.flush()


def write_page(path: str, text: str) -> str | None:
    """Write one standalone page (a catalogue, an attestation view) to `path`, or to
    stdout for "-". The file's full path, or None for stdout. OutputError if it
    cannot be written."""
    written = write_reports([Report("html", path)], {"html": lambda: text})
    return written[0] if written else None
