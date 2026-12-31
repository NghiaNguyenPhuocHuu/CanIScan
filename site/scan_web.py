"""Runs in the visitor's browser (Pyodide): picks the files of a GitHub repository to download, then scans them.

The rules, the file selection and the report are the caniscan package's own; app.js does the downloading.
"""

import json
import os
import posixpath
import shutil
import tempfile
from pathlib import Path
from typing import Dict, Iterator, List, Optional

from caniscan.discovery import IMPORTERS, SKIP_DIRS, classify, import_names
from caniscan.models import FileKind
from caniscan.parsers import load_target
from caniscan.remote import parse_url
from caniscan.report import render_json
from caniscan.scanner import scan

MAX_FILES = 500
MAX_BYTES = 20 * 1024 * 1024
SYMLINK = "120000"


class SiteError(Exception):
    """The repository can't be scanned completely. An incomplete scan must never look like a clean one."""


def target(text: str) -> str:
    """JSON [owner/repo, ref] for a URL, or for owner/repo without the host."""
    text = text.strip()
    if "://" not in text:
        for host in ("www.github.com/", "github.com/"):
            if text.lower().startswith(host):
                text = text[len(host):]
        text = "https://github.com/" + text
    return json.dumps(parse_url(text))


def _scan(folder: Path) -> str:
    return render_json(scan([folder], clone=folder))


class Repo:
    """One commit. `tree` is GitHub's answer for git/trees/<sha>?recursive=1."""

    def __init__(self, tree: str) -> None:
        data = json.loads(tree)
        if data.get("truncated"):
            raise SiteError("this repository has too many files for GitHub to list, so it can't be scanned here")
        self.entries: Dict[str, dict] = {e["path"]: e for e in data["tree"] if e["type"] == "blob"}
        if any(p.startswith("/") or ".." in p.split("/") for p in self.entries):
            raise SiteError("this repository has unsafe file names")
        self.links: Dict[str, str] = {}  # downloaded symlinks: path -> target
        self.have: Dict[str, None] = {}
        self.folder = Path(tempfile.mkdtemp(prefix="caniscan-")).resolve()

    def _open(self, path: str) -> Iterator[str]:
        """The entries that must be downloaded to read `path`: every symlink on the way, then the file."""
        for _ in range(40):  # a symlink loop ends here
            parts = path.split("/")
            for i in range(1, len(parts) + 1):
                prefix = "/".join(parts[:i])
                if prefix not in self.entries:
                    continue
                yield prefix
                if prefix not in self.links:  # a regular file, or a link that is not downloaded yet
                    return
                path = _join(posixpath.dirname(prefix), self.links[prefix], *parts[i:])
                break
            else:
                return
            if not path:
                return

    def needed(self) -> str:
        """JSON list of the files to download next. Empty when everything the scan reads is there."""
        wanted: Dict[str, None] = {}
        importers: List[str] = []
        for path in self.entries:
            if classify(Path(path)) and not SKIP_DIRS.intersection(path.split("/")[:-1]):
                wanted.update(dict.fromkeys(self._open(path)))
                if posixpath.basename(path).lower() in IMPORTERS:
                    importers.append(path)
        seen = set()
        while importers:
            path = importers.pop()
            if path in seen:
                continue
            seen.add(path)
            for names in import_names(load_target(self.folder / path, FileKind.INSTRUCTIONS).text):
                for name in names:
                    found = _join(posixpath.dirname(path), name)
                    files = list(self._open(found)) if found else []
                    if files:
                        wanted.update(dict.fromkeys(files))
                        importers.append(found)
        size = sum(self.entries[p].get("size", 0) for p in wanted)
        if len(wanted) > MAX_FILES or size > MAX_BYTES:
            raise SiteError(f"this repository has too many agent files to scan here ({len(wanted)} files, "
                            f"{size / 1048576:.1f} MB; the limit is {MAX_FILES} files or {MAX_BYTES // 1048576} MB)")
        return json.dumps([p for p in wanted if p not in self.have])

    def add(self, path: str, data: bytes) -> None:
        data = bytes(data)
        entry = self.entries[path]
        if len(data) != entry.get("size"):
            raise SiteError(f"GitHub sent an incomplete copy of {path!r}")
        dest = self.folder / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        if entry["mode"] == SYMLINK:  # a real link, so the scanner's own symlink checks apply
            self.links[path] = data.decode("utf-8", "surrogateescape")
            os.symlink(self.links[path], dest)
        else:
            dest.write_bytes(data)
        self.have[path] = None

    def report(self) -> str:
        if json.loads(self.needed()):
            raise SiteError("not every file was downloaded")
        return _scan(self.folder)

    def close(self) -> None:
        shutil.rmtree(self.folder, ignore_errors=True)


def _join(folder: str, *names: str) -> Optional[str]:
    """A path inside the repository, or None when it is absolute or climbs out."""
    if names[0].startswith(("/", "~")):
        return None
    out: List[str] = []
    for part in posixpath.join(folder, *names).split("/"):
        if part == "..":
            if not out:
                return None
            out.pop()
        elif part not in ("", "."):
            out.append(part)
    return "/".join(out) or None


def demo() -> str:
    import make_demo

    folder = Path(tempfile.mkdtemp(prefix="caniscan-")).resolve()
    try:
        make_demo.main(folder)
        return _scan(folder)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
