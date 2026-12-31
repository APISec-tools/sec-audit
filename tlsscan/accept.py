"""Accepted risks: red or orange findings that someone accountable decided to live
with for a while, with a reason, in an attest file (--attest FILE; prodscan's
attest file holds the same tables, beside its checklist answers).

An accepted finding keeps its severity in every report, shown apart with who
accepted it, when, until when and why, but it no longer counts toward the verdict or
the exit code. An acceptance covers the severity it names and anything milder: a
finding that gets worse than that counts again, and so does one whose acceptance
has expired. Every acceptance expires, at most a year after it was given, so that
it is decided again.

The file is TOML, one table per finding id:

    [findings.server-header]
    severity = "orange"          # the worst severity accepted: orange or red
    by = "security officer"
    date = 2026-12-29
    expires = 2027-06-30         # at most a year after date
    reason = "The load balancer strips the header for outside clients"
    ticket = "SEC-142"           # optional: the entry in your risk register

The parsing is public so that a tool built on tlsscan can read the same tables from
its own files (parse_acceptances)."""

from __future__ import annotations

import difflib
import tomllib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from .findings import Finding, Severity
from .text import clean_server_text

ACCEPT_SEVERITIES = {"orange": Severity.COULD, "red": Severity.MUST}
ACCEPT_KEYS = {"severity", "by", "date", "expires", "reason", "ticket"}
MAX_TERM_DAYS = 366          # an acceptance lasts at most a year (a leap year's)
MAX_REASON = 500
MAX_TICKET = 100
MAX_FILE_SIZE = 1024 * 1024


class AcceptanceError(Exception):
    """The attest file is unusable (a usage error: exit 3)."""


@dataclass(frozen=True)
class Acceptance:
    finding: str
    severity: Severity      # the worst severity accepted (COULD or MUST)
    by: str                 # cleaned
    date: date
    expires: date           # the last day it holds
    reason: str             # cleaned, at most MAX_REASON characters
    ticket: str = ""        # cleaned, at most MAX_TICKET characters

    def expired(self, today: date) -> bool:
        return today > self.expires

    def covers(self, severity: Severity, today: date) -> bool:
        """Whether this acceptance covers a finding of that severity today."""
        return Severity.OK < severity <= self.severity and not self.expired(today)

    def describe(self) -> str:
        """"accepted (orange) by X on D, until E: reason (ticket)"."""
        ticket = f" ({self.ticket})" if self.ticket else ""
        return (f"accepted ({self.severity.colour}) by {self.by} on {self.date.isoformat()}, "
                f"until {self.expires.isoformat()}: {self.reason}{ticket}")

    def to_dict(self) -> dict:
        return {"severity": self.severity.colour, "by": self.by, "date": self.date.isoformat(),
                "expires": self.expires.isoformat(), "reason": self.reason,
                "ticket": self.ticket or None}


@dataclass
class Acceptances:
    path: str
    entries: dict[str, Acceptance] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


def is_date(value: object) -> bool:
    """A TOML date (2026-12-29), not a date-time."""
    return isinstance(value, date) and not isinstance(value, datetime)


# A 'date' may be a day ahead of the local date (written in another time zone), no more
FUTURE_TOLERANCE_DAYS = 1


def date_error(given: date, today: date) -> str | None:
    """What is wrong with the day a risk was accepted or a check answered, if anything.
    A date in the future is refused: the one-year limit counts from it, so a future
    date would keep an acceptance in force for as long as it likes."""
    if (given - today).days > FUTURE_TOLERANCE_DAYS:
        return (f"'date' is {given.isoformat()}, in the future (today is {today.isoformat()}): "
                "give the day it was decided")
    return None


def term_error(given: date, expires: date) -> str | None:
    """What is wrong with an acceptance's term, if anything."""
    if expires < given:
        return "'expires' is before 'date'"
    if (expires - given).days > MAX_TERM_DAYS:
        return (f"'expires' is more than a year after 'date' ({(expires - given).days} days): "
                "accept it for a year at most, then decide again")
    return None


def unknown_id_hint(given: str, known: Iterable[str], what: str = "finding") -> str:
    """"; did you mean cbc?", or how to find the right id when nothing is close."""
    match = difflib.get_close_matches(given, sorted(known), n=1)
    if match:
        return f"; did you mean {match[0]}?"
    return (f"; {what} ids look like {next(iter(sorted(known)), '?')}: the HTML report shows "
            f"each {what}'s id, with the table to copy")


def unknown_key(key: str, top_keys: Iterable[str] = ()) -> str:
    """"unknown key 'x'", explained when it is a top-level key written inside a table."""
    msg = f"unknown key '{clean_server_text(key)}'"
    if key in set(top_keys):
        msg += (f" ({clean_server_text(key)} is a top-level key: in TOML, a key below a "
                "[table] line belongs to that table, so move it above the first table)")
    return msg


def parse_acceptances(entries: object, known_ids: Iterable[str], errors: list[str],
                      notes: list[str], *, table: str = "findings",
                      today: date | None = None,
                      hint: Callable[[str], str | None] | None = None,
                      top_keys: Iterable[str] = ()) -> dict[str, Acceptance]:
    """Validate the [findings.<id>] tables of a TOML document (`entries`: its
    `findings` value). Problems go to `errors`, remarks to `notes`; the file is the
    user's, so every value of it that a message or a report shows is cleaned.
    `hint(id)` may explain an unknown id better than a close match (a tool built on
    tlsscan knows its other kinds of id). `top_keys` are the file's own top-level keys:
    one found in a table was written below the table's header line."""
    known = set(known_ids)
    today = today or date.today()
    out: dict[str, Acceptance] = {}
    if not isinstance(entries, dict):
        errors.append(f"'{table}' must be a table of [{table}.<finding id>] entries")
        return out
    for fid, entry in entries.items():
        where = f"[{table}.{clean_server_text(fid)}]"
        if fid not in known:
            better = hint(fid) if hint is not None else None
            errors.append(f"{where}: no such finding"
                          + (f"; {better}" if better else unknown_id_hint(fid, known)))
            continue
        if not isinstance(entry, dict):
            errors.append(f"{where}: must be a table with severity, by, date, expires and "
                          "reason")
            continue
        problems = [unknown_key(k, top_keys) for k in sorted(set(entry) - ACCEPT_KEYS)]
        missing = [k for k in ("severity", "by", "date", "expires", "reason") if k not in entry]
        if missing:
            problems.append("needs " + ", ".join(missing)
                            + " (who accepted the risk, when, until when and why)")
        severity = entry.get("severity")
        if "severity" in entry and severity not in ACCEPT_SEVERITIES:
            problems.append("'severity' must be \"orange\" or \"red\": the worst severity "
                            "accepted")
        texts = {k: entry.get(k, "") for k in ("by", "reason", "ticket")}
        if any(not isinstance(v, str) for v in texts.values()):
            problems.append("'by', 'reason' and 'ticket' must be text")
        elif any(k in entry and not texts[k].strip() for k in ("by", "reason")):
            problems.append("'by' and 'reason' must not be empty")
        given, expires = entry.get("date"), entry.get("expires")
        dated = True
        for key, value in (("date", given), ("expires", expires)):
            if key in entry and not is_date(value):
                problems.append(f"'{key}' must be a date, written without quotes "
                                f"({key} = {today.isoformat()})")
                dated = False
        if dated and "date" in entry:
            problems += [x for x in (date_error(given, today),) if x]
        if dated and "date" in entry and "expires" in entry:
            problem = term_error(given, expires)
            if problem:
                problems.append(problem)
        if problems:
            errors += [f"{where}: {p}" for p in problems]
            continue
        out[fid] = Acceptance(fid, ACCEPT_SEVERITIES[severity],
                              clean_server_text(texts["by"].strip()), given, expires,
                              clean_server_text(texts["reason"].strip(), MAX_REASON),
                              clean_server_text(texts["ticket"].strip(), MAX_TICKET))
    return out


def read_toml(path: str | Path, what: str, error: type[Exception]) -> dict:
    """A user's TOML file, at most 1 MiB; `error` says what is wrong with it."""
    p = Path(path)
    try:
        if p.stat().st_size > MAX_FILE_SIZE:
            raise error(f"{p}: larger than 1 MiB, not {what}")
        with p.open("rb") as f:
            return tomllib.load(f)
    except OSError as e:
        raise error(f"cannot read {p}: {e.strerror}") from e
    except tomllib.TOMLDecodeError as e:
        raise error(f"{p} is not valid TOML: {e}") from e
    except UnicodeDecodeError as e:
        raise error(f"{p} is not UTF-8 text (byte {e.start})") from e


def load_acceptances(path: str | Path, known_ids: Iterable[str], *,
                     today: date | None = None) -> Acceptances:
    """Read and validate tlsscan's attest file (--attest). Every problem is listed in
    one AcceptanceError."""
    doc = read_toml(path, "an attest file", AcceptanceError)
    errors: list[str] = []
    out = Acceptances(str(path))
    for key in sorted(set(doc) - {"findings"}):
        theirs = ("; product and [checks] tables are prodscan's: give this file to prodscan "
                  "--attest" if key in ("product", "checks") else "")
        errors.append(f"unknown key '{clean_server_text(key)}' (tlsscan's attest file holds "
                      f"[findings.<id>] tables only{theirs})")
    out.entries = parse_acceptances(doc.get("findings", {}), known_ids, errors, out.notes,
                                    today=today)
    if errors:
        raise AcceptanceError(f"{path}:\n  " + "\n  ".join(errors))
    return out


def apply_acceptances(findings: Iterable[Finding], accepted: Mapping[str, Acceptance],
                      today: date | None = None) -> None:
    """Mark each red or orange finding that an acceptance covers today
    (Finding.accepted), and say on the others why theirs does not
    (Finding.acceptance_note): expired, a milder severity, or a finding that is green
    now and needs it no more."""
    today = today or date.today()
    for f in findings:
        acc = accepted.get(f.id)
        f.accepted, f.acceptance_note = None, ""
        if acc is None:
            continue
        if f.severity == Severity.OK:
            f.acceptance_note = (f"green now: the acceptance by {acc.by} (until "
                                 f"{acc.expires.isoformat()}) can be removed")
        elif acc.expired(today):
            f.acceptance_note = (f"not accepted any more: the acceptance by {acc.by} expired "
                                 f"on {acc.expires.isoformat()}; it counts again")
        elif f.severity > acc.severity:
            f.acceptance_note = (f"not accepted: it is {f.severity.colour} now, worse than the "
                                 f"{acc.severity.colour} accepted by {acc.by} on "
                                 f"{acc.date.isoformat()}")
        else:
            f.accepted = acc
