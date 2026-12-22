"""CS012: a file the scanner could not check is a finding, not just a warning (fail closed)."""

from __future__ import annotations

from typing import Iterator

from ..models import FileKind, Finding, ParseFailure, ScanTarget, Severity
from .base import make
from .catalog import CONFIG_UNPARSEABLE


def check_unparseable(target: ScanTarget) -> Iterator[Finding]:
    failure = target.parse_failure
    if failure == ParseFailure.UNPARSEABLE and target.kind == FileKind.CONFIG:
        detail = (target.parse_error or "").replace("could not parse: ", "", 1)
        yield make(CONFIG_UNPARSEABLE, target,
                   f"Config could not be parsed, so its servers and settings were not checked: {detail[:120]}",
                   line=target.parse_error_line)
    elif failure == ParseFailure.NO_TOML and target.kind == FileKind.CONFIG:
        yield make(CONFIG_UNPARSEABLE, target,
                   "Config was not checked: TOML parsing needs Python 3.11+ or the 'tomli' package")
    elif failure in (ParseFailure.TOO_LARGE, ParseFailure.NOT_REGULAR, ParseFailure.OUTSIDE):
        what = {FileKind.CONFIG: "Config", FileKind.SCRIPT: "Hook script"}.get(target.kind, "Instruction file")
        if failure == ParseFailure.TOO_LARGE:
            # Padding a file past the size limit is a cheap way to hide it from the scan.
            yield make(CONFIG_UNPARSEABLE, target, f"{what} is larger than the scan limit, so nothing in it was checked")
        elif failure == ParseFailure.NOT_REGULAR:
            yield make(CONFIG_UNPARSEABLE, target,
                       f"{what} is not a regular file (a FIFO, device or socket), so it was not read")
        else:
            yield make(CONFIG_UNPARSEABLE, target,
                       f"{what} is a symlink to a file outside the scanned folder, so it was not read; "
                       "scan the folder it points into to check it", severity=Severity.MEDIUM)
    # UNREADABLE stays a warning: the client can't read the file either, and permission noise
    # (a root-owned cache, a file deleted mid-scan) would make CS012 fail every CI run.
