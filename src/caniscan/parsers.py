"""Load config files and normalise MCP server entries across clients.

Supported shapes:
  * {"mcpServers": {...}}          Claude Desktop, Cursor, Windsurf, Cline, Roo, Gemini CLI, .mcp.json
  * {"servers": {...}}             VS Code .vscode/mcp.json
  * {"mcp": {"servers": {...}}}    VS Code settings.json
  * {"context_servers": {...}}     Zed
  * [mcp_servers.<name>]           Codex CLI config.toml
  * {"projects": {path: {"mcpServers": ...}}}   Claude Code ~/.claude.json
"""

from __future__ import annotations

import codecs
import json
import re
import stat
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .models import FileKind, HookCommand, McpServer, ParseFailure, ScanTarget

try:  # Python 3.11+
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover - exercised on 3.9/3.10
    try:
        import tomli as tomllib  # type: ignore[no-redef]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]

MAX_FILE_BYTES = 20 * 1024 * 1024
SERVER_CONTAINER_KEYS = ("mcpServers", "servers", "context_servers", "mcp_servers")
SERVER_HINT_KEYS = ("command", "url", "serverUrl", "httpUrl")


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments plus trailing commas, preserving line numbers."""
    out: List[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            end = n if j == -1 else j + 2
            out.append("\n" * text.count("\n", i, end))
            i = end
            continue
        out.append(c)
        i += 1
    return _strip_trailing_commas("".join(out))


def _strip_trailing_commas(text: str) -> str:
    """Drop commas directly before } or ], but never inside a string.

    A plain regex would also rewrite string values such as "a,}", so the scanner
    would see different data than the client that loads the file (a parser differential).
    """
    out: List[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif c == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j >= n or text[j] not in "}]":
                out.append(c)
        else:
            out.append(c)
        i += 1
    return "".join(out)


# UTF-32-LE must come before UTF-16-LE: FF FE 00 00 starts with FF FE.
_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32-le"),
    (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
)


def _sniff_utf16(raw: bytes) -> Optional[str]:
    """UTF-16 without a BOM: mostly-ASCII text puts a NUL in every other byte."""
    head = raw[:4096]
    pairs = len(head) // 2
    if pairs < 2:
        return None
    odd = head[1::2].count(0)
    even = head[0::2].count(0)
    if odd >= 0.3 * pairs and even <= 0.05 * pairs:
        return "utf-16-le"
    if even >= 0.3 * pairs and odd <= 0.05 * pairs:
        return "utf-16-be"
    return None


def decode_bytes(raw: bytes) -> Tuple[str, str]:
    """Decode a file the way an editor would: by BOM, then by a UTF-16 sniff, else UTF-8.

    Returns (text without the BOM, encoding name). Undecodable bytes become U+FFFD.
    """
    for bom, encoding in _BOMS:
        if raw.startswith(bom):
            codec = "utf-8" if encoding == "utf-8-sig" else encoding
            return raw[len(bom):].decode(codec, "replace"), encoding
    encoding = _sniff_utf16(raw) or "utf-8"
    return raw.decode(encoding, "replace"), encoding


def load_jsonc(text: str) -> Any:
    text = text.lstrip("﻿")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return json.loads(strip_jsonc(text))


def _str_list(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(v) for v in value if v is not None]
    if isinstance(value, str):
        return [value]
    return []


def _str_dict(value: Any) -> Dict[str, str]:
    if isinstance(value, dict):
        return {str(k): "" if v is None else str(v) for k, v in value.items()}
    return {}


def build_server(name: str, cfg: Dict[str, Any]) -> McpServer:
    command = cfg.get("command")
    args = cfg.get("args")
    env = cfg.get("env")
    if isinstance(command, dict):  # older Zed format: {"command": {"path", "args", "env"}}
        args = command.get("args", args)
        env = command.get("env", env)
        command = command.get("path") or command.get("command")
    return McpServer(
        name=str(name),
        command=str(command) if command is not None else None,
        args=_str_list(args),
        env=_str_dict(env),
        url=cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl"),
        headers=_str_dict(cfg.get("headers")),
        raw=cfg,
    )


def _servers_in(container: Any, prefix: Tuple[str, ...]) -> Iterable[McpServer]:
    if not isinstance(container, dict):
        return
    for name, cfg in container.items():
        if isinstance(cfg, dict) and any(k in cfg for k in SERVER_HINT_KEYS):
            server = build_server(name, cfg)
            server.key_path = prefix + (str(name),)
            yield server


def extract_servers(data: Any) -> List[McpServer]:
    servers: List[McpServer] = []
    if not isinstance(data, dict):
        return servers
    for key in SERVER_CONTAINER_KEYS:
        servers.extend(_servers_in(data.get(key), (key,)))
    mcp = data.get("mcp")
    if isinstance(mcp, dict):
        servers.extend(_servers_in(mcp.get("servers"), ("mcp", "servers")))
    projects = data.get("projects")
    if isinstance(projects, dict):
        for project, project_cfg in projects.items():
            if isinstance(project_cfg, dict):
                servers.extend(_servers_in(project_cfg.get("mcpServers"), ("projects", str(project), "mcpServers")))
    return servers


def _error_line(exc: Exception, text: str) -> Optional[int]:
    """1-based line a parser complained about, if it says. strip_jsonc keeps line numbers intact."""
    lineno = getattr(exc, "lineno", None)
    if isinstance(lineno, int) and lineno > 0:
        return lineno
    msg = str(exc)
    m = re.search(r"\bline (\d+)", msg)
    if m:
        return int(m.group(1))
    if "end of document" in msg.lower():
        return max(1, text.count("\n") + (0 if text.endswith("\n") else 1))
    return None


def _toml_value_line(text: str, key: str) -> Optional[int]:
    """Line offset of a TOML string value: the key's line, or the next one for a multi-line string."""
    m = re.search(rf'^[ \t]*"?{re.escape(key)}"?[ \t]*=(.*)$', text, re.M)
    if not m:
        return None
    line = text.count("\n", 0, m.start()) + 1
    return line if m.group(1).strip() in ('"""', "'''") else line - 1


def _toml_prompt_views(target: ScanTarget) -> None:
    """Gemini command files: the model reads the parsed prompt, so scan that too.

    TOML escapes ("Ign\\u006fre", "\\U000E0049") are invisible to a raw-text scan.
    """
    if tomllib is None:
        return
    try:
        data = tomllib.loads(target.text)
    except Exception:
        return
    for key in ("prompt", "description"):
        value = data.get(key)
        offset = _toml_value_line(target.text, key)
        if isinstance(value, str) and offset is not None:
            target.alt_views.append((value, offset))


# Settings whose value is a command the client runs by itself (Claude Code).
COMMAND_SETTINGS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")
# Dev container lifecycle commands. initializeCommand runs on the host, the others in the container.
LIFECYCLE_COMMANDS = ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand",
                      "postStartCommand", "postAttachCommand")


def _commands(node: Any) -> Iterable[str]:
    """Every string under a "command" key, at any depth (Claude and Cursor hook shapes differ)."""
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "command" and isinstance(v, str):
                yield v
            else:
                yield from _commands(v)
    elif isinstance(node, list):
        for v in node:
            yield from _commands(v)


def extract_hooks(data: Any) -> List[Tuple[str, str, Tuple[str, ...]]]:
    """(where, command, key path) for each command a client runs without asking."""
    out: List[Tuple[str, str, Tuple[str, ...]]] = []
    if not isinstance(data, dict):
        return out
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for event, spec in hooks.items():
            out.extend((f"Hook '{event}'", cmd, ("hooks", str(event))) for cmd in _commands(spec))
    status = data.get("statusLine")
    if isinstance(status, dict) and isinstance(status.get("command"), str):
        out.append(("Setting 'statusLine'", status["command"], ("statusLine",)))
    for key in COMMAND_SETTINGS:
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            out.append((f"Setting '{key}'", value, (key,)))
    for key in LIFECYCLE_COMMANDS:
        value = data.get(key)  # a string, a list (one command, no shell) or {name: string or list}
        for name, cmd in (value.items() if isinstance(value, dict) else [(None, value)]):
            command = " ".join(_words(cmd))
            if command.strip():
                where = f"Dev container '{key}'" + (f" ('{name}')" if name else "")
                out.append((where, command, (key,)))
    return out


def _words(value: Any) -> List[str]:
    """Words of a VS Code task command or argument: a string, {"value": ..., "quoting": ...}, or a list of them."""
    if isinstance(value, dict):
        value = value.get("value")
    if isinstance(value, list):
        return [w for v in value for w in _words(v)]
    return [value] if isinstance(value, str) else []


def extract_tasks(data: Any) -> List[Tuple[str, str, Tuple[str, ...]]]:
    """Like extract_hooks, for .vscode/tasks.json.

    A command can come from the task, from the file's top level, or from a windows/osx/linux block in
    either. All of them are returned: the scanning machine may not be the one that opens the folder.
    """
    out: List[Tuple[str, str, Tuple[str, ...]]] = []
    systems = ("windows", "osx", "linux")
    if not isinstance(data, dict):
        return out
    for scope in [data] + [{**data, **data[s]} for s in systems if isinstance(data.get(s), dict)]:
        tasks = scope.get("tasks")
        for task in (tasks if isinstance(tasks, list) and tasks else [{}]):
            if not isinstance(task, dict):
                continue
            merged = {**scope, **task}
            for variant in [merged] + [{**merged, **merged[s]} for s in systems if isinstance(merged.get(s), dict)]:
                command = " ".join(_words(variant.get("command")) + _words(variant.get("args")))
                label = str(task.get("label") or task.get("taskName") or "unnamed")
                hook = (f"Task '{label}'", command, ("tasks", label))
                if command and hook not in out:
                    out.append(hook)
    return out


def load_target(path: Path, kind: str, display_path: str = "") -> ScanTarget:
    target = ScanTarget(path=path, kind=kind, display_path=display_path or str(path))
    try:
        st = path.stat()  # before any open: opening a FIFO blocks
        if not stat.S_ISREG(st.st_mode):
            target.parse_error = "not a regular file (FIFO, device or socket), not read"
            target.parse_failure = ParseFailure.NOT_REGULAR
            return target
        size = st.st_size
        if size <= MAX_FILE_BYTES:
            with path.open("rb") as fh:  # the reported size can be wrong (0 for /proc files)
                raw = fh.read(MAX_FILE_BYTES + 1)
            size = max(size, len(raw))
        if size > MAX_FILE_BYTES:
            target.parse_error = f"file too large ({size} bytes, limit {MAX_FILE_BYTES}), skipped"
            target.parse_failure = ParseFailure.TOO_LARGE
            return target
    except OSError as exc:
        target.parse_error = f"cannot read: {exc.strerror or exc}"
        target.parse_failure = ParseFailure.UNREADABLE
        return target
    target.text, target.encoding = decode_bytes(raw)
    if target.encoding not in ("utf-8", "utf-8-sig") and kind != FileKind.CONFIG:
        # Parser-differential defence: a "UTF-16" file may really be UTF-8 behind a stray BOM, and
        # a model that is handed the raw bytes reads that. Scan both readings.
        target.alt_views.append((raw.decode("utf-8", "replace"), 0))

    if kind == FileKind.INSTRUCTIONS and path.suffix.lower() == ".toml":
        _toml_prompt_views(target)
    if kind != FileKind.CONFIG or not target.text.strip():
        return target
    try:
        if path.suffix.lower() == ".toml":
            if tomllib is None:
                target.parse_error = "TOML parsing needs Python 3.11+ or the 'tomli' package"
                target.parse_failure = ParseFailure.NO_TOML
                return target
            target.data = tomllib.loads(target.text)
        else:
            target.data = load_jsonc(target.text)
    except Exception as exc:  # malformed user config should never crash the scan
        target.parse_error = f"could not parse: {exc}"
        target.parse_failure = ParseFailure.UNPARSEABLE
        target.parse_error_line = _error_line(exc, target.text)
        return target
    extract = extract_tasks if path.name == "tasks.json" else extract_hooks
    target.hooks = [HookCommand(where, cmd, target.line_of(cmd, target.locate(key_path)) or target.locate(key_path))
                    for where, cmd, key_path in extract(target.data)]
    target.servers = extract_servers(target.data)
    for server in target.servers:
        server.line = (
            target.locate(server.key_path)
            or target.line_of(f'"{server.name}"')
            or target.line_of(server.name)
        )
    return target
