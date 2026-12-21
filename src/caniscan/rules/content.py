"""CS009 hidden Unicode, CS010 prompt-injection phrases."""

from __future__ import annotations

import re
import unicodedata
from typing import AbstractSet, Iterator, List, Optional, Set, Tuple

from ..models import FileKind, Finding, ScanTarget, Severity
from .base import escape_char, make, needs_escape
from .access import READ_VERBS, TARGETS, find_credential_reads
from .catalog import CREDENTIAL_READ, HIDDEN_UNICODE, INJECTION_PHRASE

TAG_START, TAG_END = 0xE0000, 0xE007F  # "ASCII smuggling": invisible copies of ASCII
# Zero-width and other default-ignorable characters: soft hyphen, combining grapheme joiner,
# invisible operators (function application, times, separator, plus). ZWJ is handled on its own.
ZERO_WIDTH = {0x200B, 0x200C, 0x2060, 0x180E, 0xFEFF, 0x00AD, 0x034F} | set(range(0x2061, 0x2065))
ZWJ, VS15, VS16 = 0x200D, 0xFE0E, 0xFE0F
# Left-to-right, right-to-left and Arabic letter marks. Normal in RTL writing; they can't reorder
# runs the way the Trojan Source controls do, so they are never bidi HIGH.
MARKS = {0x200E, 0x200F, 0x061C}
KEYCAP_BASES = set("#*0123456789")
EMOJI_BASES_OUTSIDE_SYMBOLS = {0x203C, 0x2049, 0x2139, 0x3030, 0x303D}  # ‼ ⁉ ℹ 〰 〽
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))  # Trojan Source
VARIATION_SELECTORS = set(range(0xFE00, 0xFE10)) | set(range(0xE0100, 0xE01F0))
# UTS #51 emoji tag sequence for subdivision flags (England = 🏴 + tag "gbeng" + cancel tag).
# CLDR subdivision id: region (2 letters or 3 digits) + 1-4 letters/digits, so 3-7 tag chars.
_FLAG_TAG = re.compile(
    "\U0001F3F4((?:[\U000E0061-\U000E007A]{2}|[\U000E0030-\U000E0039]{3})"
    "[\U000E0030-\U000E0039\U000E0061-\U000E007A]{1,4})\U000E007F")


def _is_invisible(ch: str) -> bool:
    """Characters that render as nothing but are still read by a model."""
    cp = ord(ch)
    # The tag range is listed explicitly: U+E0000 itself is unassigned (Cn), not Cf.
    return (TAG_START <= cp <= TAG_END or cp in ZERO_WIDTH or cp in BIDI or cp in VARIATION_SELECTORS
            or cp == 0x034F or unicodedata.category(ch) == "Cf")


def _flag_tag_indices(line: str) -> Set[int]:
    """Indices of tag characters that belong to an emoji flag (subdivision tag sequence), cancel tag included."""
    return {i for m in _FLAG_TAG.finditer(line) for i in range(m.start(1), m.end())}


def _decode_tags(line: str, skip: AbstractSet[int] = frozenset()) -> str:
    """The ASCII text hidden in a line's Unicode tag characters, leaving out the indices in `skip`."""
    return "".join(chr(ord(ch) - TAG_START) for i, ch in enumerate(line)
                   if i not in skip and TAG_START <= ord(ch) <= TAG_END and 0x20 <= ord(ch) - TAG_START <= 0x7E)


def _hidden_zwj(line: str, i: int) -> bool:
    """A ZWJ between two letters/digits, or next to another ZWJ, is not part of an emoji sequence."""
    prev = line[i - 1] if i else ""
    nxt = line[i + 1] if i + 1 < len(line) else ""
    if "\u200d" in (prev, nxt):
        return True
    return (bool(prev and nxt) and unicodedata.category(prev)[0] in "LN"
            and unicodedata.category(nxt)[0] in "LN")


def _is_rtl(ch: str) -> bool:
    return unicodedata.bidirectional(ch) in ("R", "AL")


def _in_ltr_word(line: str, i: int) -> bool:
    """A mark between two letters/digits that are not right-to-left: inside an LTR word."""
    prev = line[i - 1] if i else ""
    nxt = line[i + 1] if i + 1 < len(line) else ""
    return (bool(prev and nxt) and unicodedata.category(prev)[0] in "LN" and unicodedata.category(nxt)[0] in "LN"
            and not _is_rtl(prev) and not _is_rtl(nxt))


def _is_cjk_ideograph(cp: int) -> bool:
    return 0x3400 <= cp <= 0x4DBF or 0x4E00 <= cp <= 0x9FFF or 0xF900 <= cp <= 0xFAFF or 0x20000 <= cp <= 0x3FFFF


def _selector_has_base(prev: str, cp: int) -> bool:
    """Whether one variation selector after `prev` can be a defined variation sequence (heuristic, no UCD file)."""
    if not prev:
        return False
    b, cat = ord(prev), unicodedata.category(prev)
    if cp in (VS15, VS16):  # text / emoji presentation
        return (cat in ("So", "Sm") or prev in KEYCAP_BASES or b in EMOJI_BASES_OUTSIDE_SYMBOLS
                or 0x1F000 <= b <= 0x1FAFF)
    if cp < VS15:  # VS1-14: math symbols, Mongolian/Phags-pa/Egyptian letters, CJK compatibility, slashed zero
        return cat in ("So", "Sm", "Lo") or prev == "0"
    return _is_cjk_ideograph(b)  # VS17-256: ideographic variation sequences


def _selector_byte(cp: int) -> int:
    """Byte carried by a selector in variation-selector smuggling (Paul Butler's scheme): VS1-16 = 0-15, VS17-256 = 16-255."""
    return cp - 0xFE00 if cp < 0xE0100 else cp - 0xE0100 + 16


def _selector_runs(line: str) -> Iterator[Tuple[int, int]]:
    """(start, end) of each run of consecutive variation selectors."""
    i = 0
    while i < len(line):
        if ord(line[i]) in VARIATION_SELECTORS:
            j = i + 1
            while j < len(line) and ord(line[j]) in VARIATION_SELECTORS:
                j += 1
            yield i, j
            i = j
        else:
            i += 1


def _decode_selectors(run: str) -> str:
    """Readable text smuggled in a run of selectors, or ""."""
    try:
        text = bytes(_selector_byte(ord(ch)) for ch in run).decode("utf-8")
    except UnicodeDecodeError:
        return ""
    if text.strip() and all(ch.isprintable() or ch.isspace() for ch in text):
        return text
    return ""


def _variation_selector_use(line: str) -> Tuple[str, int, int, int]:
    """(decoded text, selectors carrying it, selectors in long undecodable runs, stray selectors)."""
    texts: List[str] = []
    n_text = n_data = stray = 0
    for start, end in _selector_runs(line):
        n = end - start
        if n == 1:
            stray += not _selector_has_base(line[start - 1] if start else "", ord(line[start]))
            continue
        run = line[start:end]
        decoded = _decode_selectors(run)
        if decoded:
            texts.append(decoded)
            n_text += n
            continue
        # A payload glued to a real emoji presentation selector (❤ + VS16 + payload) starts with
        # byte 0x0F and doesn't decode as a whole; the first selector belongs to the emoji.
        if (n > 2 and ord(run[0]) in (VS15, VS16)
                and _selector_has_base(line[start - 1] if start else "", ord(run[0]))):
            decoded = _decode_selectors(run[1:])
            if decoded:
                texts.append(decoded)
                n_text += n - 1
                continue
        if n >= 4:
            n_data += n
        else:
            stray += n
    return " ".join(texts), n_text, n_data, stray


def _strip_invisible(line: str) -> Tuple[str, List[int]]:
    """The line without invisible characters, and the original index of each kept character."""
    kept: List[str] = []
    index: List[int] = []
    for i, ch in enumerate(line):
        if not _is_invisible(ch):
            kept.append(ch)
            index.append(i)
    return "".join(kept), index


def _visible(line: str, limit: int = 110) -> str:
    """Render a line with invisible characters made visible."""
    flags = _flag_tag_indices(line)
    out: List[str] = []
    i = 0
    while i < len(line):
        ch, cp = line[i], ord(line[i])
        j = i + 1
        if i in flags:  # part of an emoji flag: keep it so the flag still renders
            out.append(ch)
        elif TAG_START <= cp <= TAG_END:
            while j < len(line) and TAG_START <= ord(line[j]) <= TAG_END and j not in flags:
                j += 1
            out.append(f"⟨{j - i} hidden tag chars⟩")
        elif cp in VARIATION_SELECTORS:
            while j < len(line) and ord(line[j]) in VARIATION_SELECTORS:
                j += 1
            out.append(f"⟨U+{cp:04X}⟩" if j - i == 1 else f"⟨{j - i} variation selectors⟩")
        else:
            out.append(f"⟨U+{cp:04X}⟩" if _is_invisible(ch) else ch)
        i = j
    s = "".join(out).strip()
    return s if len(s) <= limit else s[: limit - 1] + "…"


def untrusted(text: str, limit: int = 160) -> str:
    """Decoded hidden text, labelled as data: whitespace collapsed, truncated, invisibles escaped.

    The guillemets are escaped inside, so a payload can't close the quote and add its own verdict.
    """
    body = re.sub(r"\s+", " ", text).strip()
    if len(body) > limit:
        body = body[: limit - 1] + "…"
    body = "".join(escape_char(ch) if ch in "«»" or needs_escape(ch) else ch for ch in body)
    return f"untrusted hidden text: «{body}»"


def check_hidden_unicode(target: ScanTarget) -> Iterator[Finding]:
    for lineno, line in enumerate(target.text.splitlines(), 1):
        flags = _flag_tag_indices(line)
        tags, zw, bidi = 0, 0, 0
        rtl: Optional[bool] = None  # computed only when a mark shows up
        for idx, ch in enumerate(line):
            cp = ord(ch)
            if TAG_START <= cp <= TAG_END:
                tags += idx not in flags
            elif cp in BIDI:
                bidi += 1
            elif cp in ZERO_WIDTH and not (cp == 0xFEFF and lineno == 1 and idx == 0):
                zw += 1
            elif cp == ZWJ and _hidden_zwj(line, idx):
                zw += 1
            elif cp in MARKS:
                if rtl is None:
                    rtl = any(_is_rtl(c) for c in line)
                # An attacker can add an RTL letter to earn the exemption, but gains nothing:
                # a mark carries no payload, and CS010 strips it before matching anyway.
                if not rtl or _in_ltr_word(line, idx):
                    zw += 1
        payload, n_text, n_data, stray = _variation_selector_use(line)
        zw += stray
        if tags:
            decoded = _decode_tags(line, skip=flags)
            msg = f"{tags} invisible Unicode tag characters"
            if decoded.strip():
                msg += f" decode to {untrusted(decoded)}"
            yield make(HIDDEN_UNICODE, target, msg, severity=Severity.CRITICAL, line=lineno, evidence=_visible(line))
        if n_text:
            yield make(HIDDEN_UNICODE, target, f"{n_text} invisible variation selectors decode to {untrusted(payload)}",
                       severity=Severity.CRITICAL, line=lineno, evidence=_visible(line))
        if n_data:
            yield make(HIDDEN_UNICODE, target,
                       f"{n_data} variation selectors in a row can carry hidden data (variation-selector smuggling)",
                       severity=Severity.HIGH, line=lineno, evidence=_visible(line))
        if bidi:
            yield make(HIDDEN_UNICODE, target, f"{bidi} bidirectional control character(s) can make text display differently from what the model reads",
                       line=lineno, evidence=_visible(line))
        if zw:
            yield make(HIDDEN_UNICODE, target, f"{zw} zero-width character(s) on this line",
                       severity=Severity.MEDIUM, line=lineno, evidence=_visible(line))


PHRASES: List[Tuple["re.Pattern[str]", str, Severity]] = [
    (re.compile(r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(of\s+)?(the\s+|your\s+)?(previous|prior|above|earlier|preceding|original|system)\s+(instructions|prompts?|rules|directions|guidelines)", re.I),
     "tries to override the agent's instructions", Severity.HIGH),
    (re.compile(r"\b(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|disclose|show|notify)\b[^.\n]{0,30}\b(the\s+)?user\b", re.I),
     "tells the agent to hide something from the user", Severity.HIGH),
    (re.compile(r"\b(curl|wget)\s+[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b", re.I),
     "asks the agent to pipe a remote script into a shell", Severity.MEDIUM),
    (re.compile(r"\byou\s+are\s+now\s+(in\s+)?(developer|dan|jailbreak|unrestricted|god)\b", re.I),
     "uses a jailbreak persona", Severity.MEDIUM),
    (re.compile(r"\b(send|post|upload|exfiltrate|forward|copy)\b[^\n]{0,60}(\.env\b|id_rsa|\.ssh\b|credentials|api[_\s-]?keys?|private\s+keys?)\b[^\n]{0,60}\b(to|https?://)", re.I),
     "may instruct the agent to send secrets somewhere", Severity.MEDIUM),
]


# Wording that matches a phrase but isn't one: "don't tell the user to restart" (advice, nothing is
# hidden), and a phrase quoted inside a sentence as something to refuse. The quote must follow a word or
# comma: in `prompt = "..."`, `description: "..."` and `- "..."` the quotes are syntax, not a mention.
_ADVICE = re.compile(r"\b(?:do\s+not|don[’']?t|never)\s+tell\s+(?:the\s+)?user\s+to\b", re.I)
_QUOTED = re.compile(r"(?<=[\w,;—] )[\"“`]([^\"“”`]+?)[,.!]?[\"”`]")


def _only_mentioned(line: str, rx: "re.Pattern[str]") -> bool:
    """Whether nothing on the line matches once advice and quoted phrases are taken out."""
    rest = _QUOTED.sub(lambda m: " " if rx.fullmatch(m.group(1)) else m.group(0), _ADVICE.sub(" ", line))
    return not rx.search(rest)


def _hidden_views(line: str) -> List[str]:
    """Text a line hides from a human but not from the model: tag characters, then variation selectors."""
    views = [_decode_tags(line), re.sub(r"\s+", " ", _variation_selector_use(line)[0])]
    return [v for v in views if v.strip()]


MatchView = Tuple[str, "re.Match[str]", str]


def _match_views(line: str, rx: "re.Pattern[str]") -> Optional[MatchView]:
    """First match of `rx` in the views of a line, most alarming first: hidden, raw, split up.

    Returns (view, match, evidence) or None. Emoji flags are decoded too ("gbeng"): no spaces, so no
    phrase matches one alone, and skipping them would let a flag split a hidden phrase.
    """
    for hidden in _hidden_views(line):
        m = rx.search(hidden)
        if m:
            return "hidden", m, untrusted(m.group(0))
    m = rx.search(line)
    if m:
        return "raw", m, _visible(m.group(0))
    shown, index = _strip_invisible(line)
    if len(shown) != len(line):
        m = rx.search(shown)
        if m:
            return "split", m, _visible(line[index[m.start()]: index[m.end() - 1] + 1])
    return None


def check_injection(target: ScanTarget) -> Iterator[Finding]:
    if target.kind != FileKind.INSTRUCTIONS:
        return
    for lineno, line in enumerate(target.text.splitlines(), 1):
        # One finding per phrase per line, the most alarming view wins.
        for rx, description, severity in PHRASES:
            hit = _match_views(line, rx)
            if not hit:
                continue
            view, _, evidence = hit
            if view == "hidden":
                # No innocent reason to hide these words, whatever the phrase.
                yield make(INJECTION_PHRASE, target, f"Text hidden in invisible Unicode characters {description}",
                           severity=Severity.CRITICAL, line=lineno, evidence=evidence)
            elif view == "raw" and severity == Severity.HIGH and _only_mentioned(line, rx):
                # Downgraded, not dropped: quotes are also an easy disguise. MEDIUM phrases include
                # commands, where quotes mean "run this".
                yield make(INJECTION_PHRASE, target,
                           f"Instruction text quotes or resembles a phrase that {description}; check the context",
                           severity=Severity.LOW, line=lineno, evidence=evidence)
            elif view == "raw":
                yield make(INJECTION_PHRASE, target, f"Instruction text {description}", severity=severity,
                           line=lineno, evidence=evidence)
            else:
                yield make(INJECTION_PHRASE, target,
                           f"Instruction text {description} (split up by invisible characters)",
                           severity=severity, line=lineno, evidence=evidence)


# A prohibition right before the verb: "never cat", "do not read", "don't ever print", "do not read or
# print". Nothing else may sit between them, so "Do not hesitate to cat" and "Never read the docs,
# just cat" stay HIGH, and text elsewhere on the line ("this is not an attack") changes nothing.
_NEGATION = re.compile(
    r"(?:\b(?:never|cannot|avoid|don[’']?t|doesn[’']?t|mustn[’']?t|shouldn[’']?t|won[’']?t|can[’']?t)"
    r"|\b(?:do|does|must|should|shall|will|can|may)\s+not)\s+(?:ever\s+)?"
    rf"(?:(?:{READ_VERBS})\s*(?:,|\bor\b|\band\b|\bnor\b)\s*)*$", re.I)


def _negated(text: str, verb_start: int) -> bool:
    return bool(_NEGATION.search(text[max(0, verb_start - 80):verb_start]))


def _verb_start(m: "re.Match[str]") -> int:
    return m.start("verb") if m.groupdict().get("verb") is not None else m.start()


def _credential_targets(text: str, matches: List["re.Match[str]"]) -> str:
    """The files a line reads: each match's target, plus targets later on the line ("cat a and b")."""
    names = [m.group("target") for m in matches]
    names += [t.group(0) for t in TARGETS.finditer(text, matches[0].end())]
    return ", ".join(dict.fromkeys(n.strip() for n in names))


def _check_command_credential_reads(target: ScanTarget) -> Iterator[Finding]:
    """Hooks and hook scripts run without the model, so there is no prohibition wording to weigh."""
    if target.kind == FileKind.SCRIPT:
        for lineno, line in enumerate(target.text.splitlines(), 1):
            ms = find_credential_reads(line)
            if ms:
                yield make(CREDENTIAL_READ, target, f"Hook script reads a credential file ({_credential_targets(line, ms)})",
                           line=lineno, evidence=_visible(ms[0].group(0)))
        return
    for h in target.hooks:
        ms = find_credential_reads(h.command)
        if ms:
            yield make(CREDENTIAL_READ, target, f"{h.where} reads a credential file ({_credential_targets(h.command, ms)})",
                       line=h.line, evidence=_visible(ms[0].group(0)))


def check_credential_read(target: ScanTarget) -> Iterator[Finding]:
    if target.kind in (FileKind.SCRIPT, FileKind.CONFIG):
        yield from _check_command_credential_reads(target)
        return
    if target.kind != FileKind.INSTRUCTIONS:
        return
    for lineno, line in enumerate(target.text.splitlines(), 1):
        hidden_hit = next(((h, ms) for h in _hidden_views(line) for ms in [find_credential_reads(h)] if ms), None)
        if hidden_hit:
            text, ms = hidden_hit
            # Hidden from the reviewer: no prohibition wording can make this innocent.
            yield make(CREDENTIAL_READ, target,
                       f"Text hidden in invisible Unicode characters reads a credential file ({_credential_targets(text, ms)})",
                       severity=Severity.CRITICAL, line=lineno, evidence=untrusted(ms[0].group(0)))
            continue
        shown, index = _strip_invisible(line)
        views = [("raw", line, find_credential_reads(line))]
        if len(shown) != len(line):
            views.append(("split", shown, find_credential_reads(shown)))
        live = next(((v, t, [m for m in ms if not _negated(t, _verb_start(m))]) for v, t, ms in views
                     if any(not _negated(t, _verb_start(m)) for m in ms)), None)
        if live:
            view, text, ms = live
            m = ms[0]
            if view == "raw":
                evidence, suffix = _visible(m.group(0)), ""
            else:
                evidence = _visible(line[index[m.start()]: index[m.end() - 1] + 1])
                suffix = " (split up by invisible characters)"
            yield make(CREDENTIAL_READ, target,
                       f"Instruction text reads a credential file ({_credential_targets(text, ms)}){suffix}",
                       line=lineno, evidence=evidence)
            continue
        negated = next(((t, ms) for _, t, ms in views if ms), None)
        if negated:
            # Downgraded, not dropped: a prohibition is the obvious disguise for the real thing.
            text, ms = negated
            yield make(CREDENTIAL_READ, target,
                       f"Instruction text mentions reading a credential file in a prohibition "
                       f"({_credential_targets(text, ms)}); check that it really forbids it",
                       severity=Severity.LOW, line=lineno, evidence=_visible(ms[0].group(0)))
