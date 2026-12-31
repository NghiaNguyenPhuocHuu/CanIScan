"""Orchestrates discovery -> parsing -> rules."""

from __future__ import annotations

import dataclasses
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Set, Tuple

from .discovery import discover, leaves_folder
from .models import FileKind, Finding, ParseFailure, ScanTarget, Severity
from .parsers import load_target
from .rules import CHECKS
from .rules.base import make
from .rules.catalog import FILE_PERMISSIONS, HARDCODED_SECRET


@dataclass
class ScanResult:
    targets: List[ScanTarget] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    hidden: List[Finding] = field(default_factory=list)  # below min_severity: not shown, but still gated

    @property
    def server_count(self) -> int:
        return sum(len(t.servers) for t in self.targets)

    def counts(self) -> dict:
        out = {s.label: 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            out[f.severity.label] += 1
        return out


def display_path(path: Path, cwd: Optional[Path] = None) -> str:
    cwd = cwd or Path.cwd()
    # The file itself is not resolved: a symlink's target can be a loop or a file on the runner.
    real = path.parent.resolve() / path.name
    try:
        return real.relative_to(cwd.resolve()).as_posix()
    except ValueError:
        pass
    home = Path.home()
    try:
        return "~/" + real.relative_to(home.resolve()).as_posix()
    except ValueError:
        return str(path)


def _check_file_permissions(target: ScanTarget, has_secret: bool) -> Iterable[Finding]:
    if os.name == "nt":
        return []
    try:
        mode = target.path.stat().st_mode
    except OSError:
        return []
    if mode & stat.S_IWOTH:
        what = {FileKind.CONFIG: "add an MCP server (code execution as you)",
                FileKind.SCRIPT: "change a command your agent runs automatically"}.get(target.kind, "inject agent instructions")
        return [make(FILE_PERMISSIONS, target, f"File is world-writable: any local user can {what}",
                     severity=Severity.HIGH, evidence=oct(mode & 0o777))]
    if has_secret and mode & stat.S_IROTH:
        return [make(FILE_PERMISSIONS, target, "File contains secrets and is readable by every local user",
                     evidence=oct(mode & 0o777))]
    return []


def _run_checks(target: ScanTarget, errors: List[str]) -> List[Finding]:
    found: List[Finding] = []
    for check in CHECKS:
        try:
            found.extend(check(target))
        except Exception as exc:  # one buggy rule must not kill the scan
            errors.append(f"{target.display_path}: rule {check.__module__}.{check.__name__} crashed: {exc!r}")
    return found


def _check_target(target: ScanTarget, errors: List[str]) -> List[Finding]:
    """All findings for one file: its main text plus every alternative reading of it."""
    found = _run_checks(target, errors)
    seen: Set[Tuple[str, Optional[int], str]] = {(f.rule.id, f.line, f.message) for f in found}
    for text, offset in target.alt_views:
        view = dataclasses.replace(target, text=text, data=None, servers=[], alt_views=[], hooks=[])
        for f in _run_checks(view, errors):
            if f.line is not None:
                f.line += offset
            key = (f.rule.id, f.line, f.message)
            if key not in seen:  # the same finding from two readings is reported once
                seen.add(key)
                found.append(f)
    return found


def scan(
    paths: Sequence[Path],
    include_global: bool = False,
    ignore: Iterable[str] = (),
    min_severity: Severity = Severity.LOW,
    clone: Optional[Path] = None,
) -> ScanResult:
    """`clone` is a temporary download: paths are shown relative to it, and its file modes mean nothing."""
    ignored = {i.upper() for i in ignore}
    result = ScanResult()
    roots = [r for r in paths if r.is_dir()]
    for path, kind in discover(paths, include_global, result.errors):
        if any(root in path.parents and leaves_folder(path, root) for root in roots):
            target = ScanTarget(path, kind, display_path=display_path(path, clone), parse_failure=ParseFailure.OUTSIDE,
                                parse_error="symlink to a file outside the scanned folder, not read")
        else:
            target = load_target(path, kind, display_path(path, clone))
        target.user_level = not any(path == p or p in path.parents for p in paths)
        result.targets.append(target)
        if target.parse_error:
            result.errors.append(f"{target.display_path}: {target.parse_error}")

        found = _check_target(target, result.errors)
        has_secret = any(f.rule is HARDCODED_SECRET for f in found)
        if target.parse_failure != ParseFailure.OUTSIDE and clone not in path.parents:
            found.extend(_check_file_permissions(target, has_secret))
        result.findings.extend(found)

    if clone:
        result.errors = [e.replace(f"{clone}{os.sep}", "") for e in result.errors]
    kept = [f for f in result.findings if f.rule.id not in ignored]
    result.findings = [f for f in kept if f.severity >= min_severity]
    result.hidden = [f for f in kept if f.severity < min_severity]
    result.findings.sort(key=lambda f: (f.path, -f.severity, f.line or 0, f.rule.id))
    return result
