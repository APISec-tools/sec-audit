"""A temporary working directory, for tests that run a whole command: its reports go
to the current directory by default, never into the repository."""

import contextlib
import os
import tempfile
from collections.abc import Iterator
from pathlib import Path


@contextlib.contextmanager
def in_temp_dir() -> Iterator[Path]:
    here = os.getcwd()
    with tempfile.TemporaryDirectory() as d:
        os.chdir(d)
        try:
            yield Path(d)
        finally:
            os.chdir(here)


def reports(d: Path, tool: str = "tlsscan") -> dict[str, str]:
    """The reports written under their default names, by extension."""
    return {f.suffix[1:]: f.read_text(encoding="utf-8") for f in d.glob(f"{tool}-*")}
