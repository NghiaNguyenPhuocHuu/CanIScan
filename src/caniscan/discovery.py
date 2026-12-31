"""Find agent/MCP config and instruction files in projects and in the user's home."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from .models import FileKind
from .parsers import load_target

CONFIG_NAMES = {
    "mcp.json",  # .cursor/, .vscode/, .roo/, ...
    ".mcp.json",  # Claude Code project servers
    "claude_desktop_config.json",
    "mcp_config.json",  # Windsurf
    "cline_mcp_settings.json",
    "mcp_settings.json",  # Roo Code
    "gemini-extension.json",
    ".devcontainer.json",  # dev container: its commands run when the container is built or opened
}
# (parent dir, file name) pairs that are agent settings files
SETTINGS_FILES = {
    (".claude", "settings.json"),
    (".claude", "settings.local.json"),
    (".gemini", "settings.json"),
    (".codex", "config.toml"),
    (".vscode", "settings.json"),  # workspace settings can hold "mcp": {"servers": ...}
    (".vscode", "tasks.json"),  # tasks can run when the folder is opened
    (".zed", "settings.json"),
    ("hooks", "hooks.json"),  # Claude Code plugin hooks
    (".cursor", "hooks.json"),
}
HOOK_DIRS = ((".claude", "hooks"), (".cursor", "hooks"))
SCRIPT_SUFFIXES = (".sh", ".bash", ".zsh", ".ps1")
INSTRUCTION_NAMES = {
    "agents.md",
    "agents.override.md",  # Codex reads it instead of AGENTS.md
    "claude.md",
    "claude.local.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
    "skill.md",  # Claude Code / Agent Skills, in .claude/skills or in a plugin's skills/
    ".roorules",
}
# Never instructions or configs, even inside a rules folder.
BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tar", ".woff", ".woff2",
    ".ttf", ".otf", ".mp4", ".so", ".dylib", ".exe", ".bin",
}
# Agent folders whose Markdown files are all read by the agent: (.claude, skills) must be
# consecutive ancestors, so ~/code/skills/repo/commands/x.md is not picked up.
MARKDOWN_DIRS = (
    (".claude", "skills"), (".claude", "commands"), (".claude", "agents"), (".claude", "rules"),
    (".claude", "output-styles"), (".github", "agents"), (".kiro", "steering"),
)
IMPORTERS = ("claude.md", "claude.local.md")  # files whose @path mentions Claude Code loads
_IMPORT = re.compile(r"(?<!\w)@((?:\\ |\S)+)")
GLOBAL_DIRS = ("skills", "commands", "agents", "rules", "output-styles", "hooks")  # under ~/.claude; never walk ~/.claude itself
GLOBAL_ENTRY_FILE_LIMIT = 2000  # per skill/command entry, so one huge folder can't starve the rest
GLOBAL_TOTAL_FILE_LIMIT = 20000
SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build",
    ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "site-packages", "target",
}

Found = Tuple[Path, str]


def _seq_in(dirs: Sequence[str], seq: Sequence[str]) -> bool:
    """Whether `seq` appears as consecutive entries of `dirs`."""
    n = len(seq)
    return any(tuple(dirs[i:i + n]) == tuple(seq) for i in range(len(dirs) - n + 1))


def classify(path: Path) -> Optional[str]:
    name = path.name
    low = name.lower()
    if path.suffix.lower() in BINARY_SUFFIXES:
        return None
    if name in CONFIG_NAMES or (path.parent.name, name) in SETTINGS_FILES:
        return FileKind.CONFIG
    if name == "devcontainer.json" and ".devcontainer" in path.parts[-3:-1]:  # .devcontainer/[<name>/]
        return FileKind.CONFIG
    if low in INSTRUCTION_NAMES or low.startswith((".roorules-", ".clinerules-")):
        return FileKind.INSTRUCTIONS
    dirs = [d.lower() for d in path.parts[:-1]]
    if low.endswith(".md") and any(_seq_in(dirs, seq) for seq in MARKDOWN_DIRS):
        return FileKind.INSTRUCTIONS
    if any(_seq_in(dirs, seq) for seq in HOOK_DIRS):
        return None if name.startswith(".") else FileKind.SCRIPT
    if low.endswith(".toml") and _seq_in(dirs, (".gemini", "commands")):
        return FileKind.INSTRUCTIONS  # the prompt is read by the model; see parsers.load_target
    # Roo Code reads every file in .roo/rules/ and .roo/rules-<mode>/
    for i in range(len(dirs) - 1):
        if dirs[i] == ".roo" and (dirs[i + 1] == "rules" or dirs[i + 1].startswith("rules-")):
            return None if name.startswith(".") else FileKind.INSTRUCTIONS
    parts = set(path.parts[:-1])
    if low.endswith(".mdc") and ".cursor" in parts:
        return FileKind.INSTRUCTIONS
    if low.endswith((".instructions.md", ".prompt.md")):
        return FileKind.INSTRUCTIONS
    if low.endswith(".md") and (".clinerules" in parts or ".windsurf" in parts):
        return FileKind.INSTRUCTIONS
    return None


def classify_explicit(path: Path) -> str:
    """A file the user named directly is always scanned."""
    kind = classify(path)
    if kind:
        return kind
    if path.suffix.lower() in (".json", ".jsonc", ".toml"):
        return FileKind.CONFIG
    if path.suffix.lower() in SCRIPT_SUFFIXES:
        return FileKind.SCRIPT
    return FileKind.INSTRUCTIONS


def walk(
    root: Path,
    follow_links: bool = False,
    limit: Optional[int] = None,
    warnings: Optional[List[str]] = None,
    stats: Optional[Dict[str, int]] = None,
) -> Iterator[Found]:
    """Classified files under root. With `limit`, stop after that many files (classified or not)."""
    seen_dirs = set()
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=follow_links):
        if follow_links:  # a symlink back up the tree would loop forever
            real = os.path.realpath(dirpath)
            if real in seen_dirs:
                dirnames[:] = []
                continue
            seen_dirs.add(real)
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            if limit is not None and count >= limit:
                if warnings is not None:
                    warnings.append(f"{root}: stopped after {limit} files; the rest was not scanned")
                return
            count += 1
            if stats is not None:
                stats["files"] = stats.get("files", 0) + 1
            p = Path(dirpath) / fname
            kind = classify(p)
            if kind:
                yield p, kind


def _walk_global_dir(d: Path, warnings: Optional[List[str]]) -> Iterator[Found]:
    """~/.claude/skills and friends: each entry walked on its own, following symlinks, with caps.

    os.walk is top-down, so a skill's SKILL.md is reached before anything nested in it.
    """
    try:
        entries = sorted(d.iterdir())
    except OSError:
        return
    stats: Dict[str, int] = {"files": 0}
    for entry in entries:
        remaining = GLOBAL_TOTAL_FILE_LIMIT - stats["files"]
        if remaining <= 0:
            if warnings is not None:
                warnings.append(f"{d}: stopped after {GLOBAL_TOTAL_FILE_LIMIT} files; the rest was not scanned")
            return
        if entry.is_dir():
            yield from walk(entry, follow_links=True, limit=min(GLOBAL_ENTRY_FILE_LIMIT, remaining),
                            warnings=warnings, stats=stats)
        elif entry.is_file():
            stats["files"] += 1
            kind = classify(entry)
            if kind:
                yield entry, kind


def _app_data_dir(home: Path) -> Path:
    if sys.platform == "darwin":
        return home / "Library" / "Application Support"
    if os.name == "nt":
        return Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    return Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))


def global_candidates(home: Optional[Path] = None) -> List[Found]:
    """User-level config locations for popular AI clients."""
    home = home or Path.home()
    app = _app_data_dir(home)
    vscode_user = app / "Code" / "User"
    cfg = FileKind.CONFIG
    ins = FileKind.INSTRUCTIONS
    return [
        (app / "Claude" / "claude_desktop_config.json", cfg),
        (home / ".claude.json", cfg),
        (home / ".claude" / "settings.json", cfg),
        (home / ".claude" / "settings.local.json", cfg),
        (home / ".claude" / "CLAUDE.md", ins),
        (home / ".cursor" / "mcp.json", cfg),
        (home / ".cursor" / "hooks.json", cfg),
        (home / ".codeium" / "windsurf" / "mcp_config.json", cfg),
        (home / ".gemini" / "settings.json", cfg),
        (home / ".gemini" / "GEMINI.md", ins),
        (home / ".codex" / "config.toml", cfg),
        (home / ".codex" / "AGENTS.md", ins),
        (home / ".codex" / "AGENTS.override.md", ins),
        (vscode_user / "mcp.json", cfg),
        (vscode_user / "settings.json", cfg),
        (vscode_user / "tasks.json", cfg),
        (vscode_user / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json", cfg),
        (vscode_user / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "mcp_settings.json", cfg),
        (home / ".config" / "zed" / "settings.json", cfg),
    ]


def import_names(text: str) -> Iterator[List[str]]:
    """For each @path mention in the text: the paths it can mean, most literal first."""
    for mention in _IMPORT.findall(text):
        mention = mention.replace("\\ ", " ")
        yield list(dict.fromkeys((mention, mention.split("#")[0], mention.rstrip(".,;:!?)]}\"'`*_>"))))


def _imports(path: Path, root: Path, visited: Set[Path], warnings: Optional[List[str]]) -> Iterator[Path]:
    """Files that `path` pulls in with @path, and the files those pull in, as long as they are inside `root`.

    Looser than Claude Code on purpose: mentions in code and imports past its depth limit are followed
    too, so no trick with fences or nesting can hide a file. `visited` is what ends the search.
    """
    root = Path(os.path.abspath(root))
    todo = [Path(os.path.abspath(path))]
    while todo:
        current = todo.pop()
        if current in visited:
            continue
        visited.add(current)
        for names in import_names(load_target(current, FileKind.INSTRUCTIONS).text):
            for name in names:
                try:
                    found = Path(os.path.abspath(current.parent / Path(name).expanduser()))
                    # Checked before touching the disk: a scanned repo must not make the scanner open
                    # ~/.ssh or a network share (\\\\host\\x sends Windows credentials).
                    if root not in found.parents:
                        # No warning for "@/x": in JS projects that is usually an import alias.
                        if found != root and not name.startswith("/") and warnings is not None:
                            warnings.append(f"{current}: imports @{name}, outside the scanned folder; not scanned")
                        break
                    if found.is_file() and root.resolve() in found.resolve().parents:
                        yield found
                        todo.append(found)
                        break
                except (OSError, RuntimeError, ValueError):  # not a usable path
                    continue


def leaves_folder(path: Path, root: Path) -> bool:
    """A file under `root` that is a symlink out of it."""
    try:
        return root.resolve() not in path.resolve().parents
    except (OSError, RuntimeError):  # a symlink loop: reading it fails as unreadable
        return False


def discover(paths: Iterable[Path], include_global: bool, warnings: Optional[List[str]] = None) -> List[Found]:
    found: List[Found] = []
    seen = set()

    def add_imports(p: Path, root: Path, visited: Set[Path]) -> None:
        if p.name.lower() in IMPORTERS:
            for q in _imports(p, root, visited, warnings):
                add(q, classify(q) or FileKind.INSTRUCTIONS)

    def add(p: Path, kind: str) -> None:
        try:
            key = p.resolve()
        except (OSError, RuntimeError):  # RuntimeError: a symlink loop before Python 3.13
            key = p
        if key not in seen:
            seen.add(key)
            found.append((p, kind))

    for root in paths:
        if root.is_file():
            add(root, classify_explicit(root))
            add_imports(root, root.parent, set())
        elif root.is_dir():
            visited: Set[Path] = set()
            for p, kind in walk(root):
                add(p, kind)
                if not leaves_folder(p, root):  # the scanner reports it unread, so don't read its imports
                    add_imports(p, root, visited)
    if include_global:
        for p, kind in global_candidates():
            if p.is_file():
                add(p, kind)
                add_imports(p, p.parent, set())
        for name in GLOBAL_DIRS:
            d = Path.home() / ".claude" / name
            if d.is_dir():
                for p, kind in _walk_global_dir(d, warnings):
                    add(p, kind)
    return found
