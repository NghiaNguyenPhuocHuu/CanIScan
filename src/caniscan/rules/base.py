"""Helpers shared by rule implementations."""

from __future__ import annotations

import re
import unicodedata
from typing import List, Optional, Tuple

from ..models import Finding, McpServer, Rule, ScanTarget, Severity, normalize_executable


# Format, control, surrogate and line/paragraph separator characters, plus the invisible
# selectors and all of plane 14 (tags, VS17-256 and the unassigned rest, which renders as nothing).
# Other unassigned code points (Cn) are left alone: newer emoji are Cn on old Pythons.
_ESCAPE_CATEGORIES = {"Cc", "Cf", "Cs", "Zl", "Zp"}


def needs_escape(ch: str) -> bool:
    cp = ord(ch)
    return (unicodedata.category(ch) in _ESCAPE_CATEGORIES or 0xFE00 <= cp <= 0xFE0F
            or 0xE0000 <= cp <= 0xEFFFF or cp == 0x034F)


def escape_char(ch: str) -> str:
    return f"\u27e8U+{ord(ch):04X}\u27e9"


def printable(text: str) -> str:
    """Text that is safe to put in any report: invisible and control characters become ⟨U+XXXX⟩.

    Reports are read by people (terminals interpret escape sequences) and, more and more, by
    agents (which read invisible characters). Neither should get the scanned file's payload back.
    """
    return "".join(escape_char(ch) if needs_escape(ch) else ch for ch in text)


def make(
    rule: Rule,
    target: ScanTarget,
    message: str,
    *,
    severity: Optional[Severity] = None,
    line: Optional[int] = None,
    server: Optional[str] = None,
    evidence: Optional[str] = None,
) -> Finding:
    return Finding(
        rule=rule,
        severity=severity or rule.severity,
        path=target.display_path,
        message=printable(message),
        line=line,
        server=printable(server) if server is not None else None,
        evidence=printable(evidence) if evidence is not None else None,
    )


def redact(secret: str) -> str:
    """Never print a full secret: keep a short prefix so the user can find it."""
    s = secret.strip()
    if len(s) <= 8:
        return "*" * len(s)
    return f"{s[:4]}…**** ({len(s)} chars)"


_REFERENCE = re.compile(r"\$\{[^}]+\}|^\$[A-Za-z_]\w*$|%[A-Za-z_]\w*%|\{\{[^}]+\}\}")
_PLACEHOLDER_HINTS = (
    "your", "<", "xxxx", "changeme", "change-me", "change_me", "placeholder", "example",
    "replace", "insert", "dummy", "redacted", "...", "todo", "fixme", "sample",
)


def is_reference_or_placeholder(value: str) -> bool:
    """True for ${env:X}, $VAR, %VAR%, {{x}}, <your-key>, YOUR_TOKEN_HERE, xxxx, etc."""
    v = value.strip()
    if not v:
        return True
    if _REFERENCE.search(v):
        return True
    low = v.lower()
    if any(h in low for h in _PLACEHOLDER_HINTS):
        return True
    if re.search("[*\u2022]{4}", v):  # masked: ghp_****, sk-••••
        return True
    return len(set(v)) <= 2


def command_line(server: McpServer) -> Tuple[str, List[str]]:
    """Return (executable, args), unwrapping Windows-style `cmd /c npx ...`."""
    exe = server.executable
    args = list(server.args)
    if exe == "cmd" and args and args[0].lower() in ("/c", "/k") and len(args) > 1:
        exe = normalize_executable(args[1])
        args = args[2:]
    return exe, args
