"""Run the working copy of CanIScan on a pinned corpus of real repositories and compare runs.

Usage: python tools/realworld.py fetch|scan|compare|add QUERY (see CONTRIBUTING.md).
Some corpus repos are malware samples: never open the cache in an editor or run anything in it.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from caniscan import __version__  # noqa: E402
from caniscan.discovery import SKIP_DIRS, classify  # noqa: E402

CORPUS = ROOT / "tools" / "corpus.txt"
DEFAULT_CACHE = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "caniscan-realworld"
REPO = re.compile(r"^[\w.-]+/[\w.-]+$")
SHA = re.compile(r"^[0-9a-f]{40}$")
SEVERITIES = ("critical", "high", "medium", "low")
Entry = Tuple[str, str, List[str]]


def parse_corpus(text: str) -> List[Entry]:
    """[(owner/repo, sha, extra paths)]. Values end up in git arguments and paths, so check them."""
    entries = []
    for n, line in enumerate(text.splitlines(), 1):
        # shortcut: extra paths can't hold spaces or '#'; add quoting when a sample needs it
        tokens = line.split("#", 1)[0].split()
        if not tokens:
            continue
        repo, _, sha = tokens[0].partition("@")
        if not REPO.match(repo) or "" in (part.strip(".") for part in repo.split("/")) or not SHA.match(sha):
            raise ValueError(f"corpus.txt:{n}: expected owner/repo@<40-hex sha>, got {tokens[0]!r}")
        for extra in tokens[1:]:
            parts = PurePosixPath(extra).parts
            if (extra.startswith(("/", "-")) or "\\" in extra or ":" in extra or ".." in parts
                    or PureWindowsPath(extra).is_absolute()):
                raise ValueError(f"corpus.txt:{n}: extra path must be relative and stay inside the repo: {extra!r}")
        entries.append((repo, sha, tokens[1:]))
    return entries


def wanted(tree_paths: List[str], extras: List[str]) -> List[str]:
    # .md files are kept because CLAUDE.md @imports are almost always Markdown.
    # shortcut: imports of other file types are not downloaded, add them as extras when they matter.
    def keep(p: str) -> bool:
        path = PurePosixPath(p)
        return not SKIP_DIRS.intersection(path.parts[:-1]) and (
            classify(Path(p)) is not None or p.lower().endswith(".md"))
    return [p for p in tree_paths if p in extras or keep(p)]


def sparse_patterns(paths: List[str]) -> str:
    # Anchored literals in gitignore syntax. shortcut: names with a newline are skipped (a pattern is one line).
    return "".join("/" + re.sub(r"([\\*?\[\] !#])", r"\\\1", p) + "\n" for p in paths if "\n" not in p)


def git(cwd: Path, *args: str) -> str:
    env = dict(os.environ, GIT_LFS_SKIP_SMUDGE="1", GIT_TERMINAL_PROMPT="0")
    out = subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, timeout=300, env=env)
    return out.stdout.decode("utf-8", "surrogateescape")


def repo_dir(cache: Path, repo: str) -> Path:
    return cache / repo.replace("/", "__")


def fetch_one(cache: Path, repo: str, sha: str, extras: List[str]) -> int:
    d = repo_dir(cache, repo)
    d.mkdir(parents=True, exist_ok=True)
    git(d, "init", "-q")
    # A named promisor remote lets the blob:none clone fetch the sparse files' blobs on checkout.
    git(d, "config", "remote.origin.url", f"https://github.com/{repo}.git")
    git(d, "config", "core.symlinks", "false")  # a symlink to ~/.ssh/... must stay a plain text file
    git(d, "config", "core.sparseCheckout", "true")
    git(d, "config", "core.sparseCheckoutCone", "false")
    try:
        have = git(d, "cat-file", "-t", sha).strip() == "commit"
    except subprocess.CalledProcessError:
        have = False
    if not have:
        git(d, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", sha)
    files = wanted(git(d, "ls-tree", "-r", "-z", "--name-only", sha).split("\0")[:-1], extras)
    (d / ".git" / "info").mkdir(exist_ok=True)
    (d / ".git" / "info" / "sparse-checkout").write_text(sparse_patterns(files), encoding="utf-8",
                                                         errors="surrogateescape")
    git(d, "checkout", "-q", "--detach", sha)
    git(d, "sparse-checkout", "reapply")  # a cached repo picks up names that discovery learned since
    return len(files)


def failure(exc: Exception) -> str:
    if isinstance(exc, subprocess.TimeoutExpired):
        return "timed out"
    if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
        lines = exc.stderr.decode("utf-8", "replace").strip().splitlines()
        return lines[-1] if lines else str(exc)
    return str(exc)


def cmd_fetch(cache: Path, entries: List[Entry]) -> int:
    failed = 0
    with ThreadPoolExecutor(4) as pool:
        jobs = {pool.submit(fetch_one, cache, r, s, x): (r, s) for r, s, x in entries}
        for job in as_completed(jobs):
            repo, sha = jobs[job]
            try:
                print(f"ok   {repo}@{sha[:12]} ({job.result()} files)")
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
                failed += 1
                print(f"FAIL {repo}: {failure(exc)}")
    return 1 if failed else 0


def scan_one(cache: Path, repo: str, sha: str, extras: List[str]) -> dict:
    d = repo_dir(cache, repo)
    try:
        if git(d, "rev-parse", "HEAD").strip() != sha:
            return {"error": "not fetched"}
    except (subprocess.CalledProcessError, OSError):
        return {"error": "not fetched"}
    # PYTHONPATH first, so the working copy runs and not an installed caniscan
    pythonpath = os.pathsep.join(filter(None, [str(ROOT / "src"), os.environ.get("PYTHONPATH")]))
    cmd = [sys.executable, "-m", "caniscan", "--no-global", "-f", "json", "--fail-on", "never", "--", ".", *extras]
    try:
        out = subprocess.run(cmd, cwd=d, env=dict(os.environ, PYTHONPATH=pythonpath), capture_output=True, timeout=600)
    except subprocess.TimeoutExpired:
        return {"error": "timed out"}
    if out.returncode:
        return {"error": out.stderr.decode("utf-8", "replace").strip()[-500:]}
    payload = json.loads(out.stdout.decode("utf-8"))
    prefix = str(d.resolve()) + os.sep  # errors may hold the resolved path (/private/tmp on macOS)
    payload["errors"] = [e.replace(prefix, "") for e in payload["errors"]]
    return payload


def cmd_scan(cache: Path, entries: List[Entry]) -> int:
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda e: scan_one(cache, *e), entries))
    commit = git(ROOT, "rev-parse", "--short", "HEAD").strip()
    run = {
        "caniscan": {"version": __version__, "commit": commit,
                     "dirty": bool(git(ROOT, "status", "--porcelain", "--untracked-files=no").strip())},
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "repos": {f"{r}@{s}": res for (r, s, _), res in zip(entries, results)},
    }
    runs = cache / "runs"
    runs.mkdir(parents=True, exist_ok=True)
    path = runs / f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{commit}.json"
    path.write_text(json.dumps(run, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{'repo':<50} files crit high  med  low errors")
    for key, res in run["repos"].items():
        if "error" in res:
            print(f"{key[:-28]:<50} ERROR {res['error'].splitlines()[-1] if res['error'] else ''}")
            continue
        s = res["summary"]
        counts = " ".join(f"{s.get(k, 0):>4}" for k in SEVERITIES)
        print(f"{key[:-28]:<50} {s['files']:>5} {counts} {len(res['errors']):>6}")
    print(f"saved {path}")
    return 0


def finding_key(f: dict) -> tuple:
    # rule name and remediation are catalog text, not results
    return tuple(f.get(k) for k in ("rule_id", "severity", "path", "line", "server", "message", "evidence"))


def _changes(a: list, b: list, order) -> List[str]:
    ca, cb = Counter(a), Counter(b)
    changed = [("-", k) for k in (ca - cb).elements()] + [("+", k) for k in (cb - ca).elements()]
    return [f"{sign} {k}" for sign, k in sorted(changed, key=lambda c: (order(c[1]), c[0] == "+"))]


def diff_runs(a: dict, b: dict) -> List[str]:
    """Findings and errors that changed, per repo in both runs (like diff: - for A, + for B)."""
    def keys(r: dict) -> list:
        return [finding_key(f) for f in r.get("findings", [])]

    def errors(r: dict) -> list:
        return [r["error"]] if "error" in r else r.get("errors", [])

    out = [f"only in A: {r}" for r in a["repos"] if r not in b["repos"]]
    out += [f"only in B: {r}" for r in b["repos"] if r not in a["repos"]]
    for repo in [r for r in a["repos"] if r in b["repos"]]:
        ra, rb = a["repos"][repo], b["repos"][repo]
        lines = _changes(keys(ra), keys(rb), lambda k: (k[2] or "", k[3] or 0, k[0] or ""))
        lines += _changes(errors(ra), errors(rb), str)
        if lines:
            out += [f"{repo}:", *lines]
    return out


def cmd_compare(cache: Path, files: List[str]) -> int:
    paths = [Path(f) for f in files] or sorted((cache / "runs").glob("*.json"))[-2:]
    if len(paths) != 2:
        print("need two runs: run scan twice, or pass two run files", file=sys.stderr)
        return 2
    a, b = (json.loads(p.read_text(encoding="utf-8")) for p in paths)
    print(f"A: {paths[0].name}\nB: {paths[1].name}")
    lines = diff_runs(a, b)
    print("\n".join(lines) if lines else "no differences")
    return 1 if lines else 0


def cmd_add(query: str) -> int:
    def gh(*args: str) -> str:
        return subprocess.run(["gh", *args], check=True, capture_output=True, text=True, timeout=120).stdout
    hits: Dict[str, List[str]] = {}
    for hit in json.loads(gh("search", "code", query, "--limit", "30", "--json", "repository,path")):
        hits.setdefault(hit["repository"]["nameWithOwner"], []).append(hit["path"])
    for repo, paths in hits.items():
        sha = gh("api", f"repos/{repo}/commits/HEAD", "--jq", ".sha").strip()
        extras = [p for p in paths if classify(Path(p)) is None]
        print(f"{repo}@{sha}" + "".join(f"  {e}" for e in extras) + f"  # {', '.join(paths)}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--cache", type=Path, default=DEFAULT_CACHE, help=f"cache folder (default: {DEFAULT_CACHE})")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("fetch", help="download the corpus config files")
    sub.add_parser("scan", help="scan the corpus and save the run")
    c = sub.add_parser("compare", help="diff two runs (default: the last two)")
    c.add_argument("runs", nargs="*", metavar="RUN")
    a = sub.add_parser("add", help="print candidate corpus lines from a GitHub code search")
    a.add_argument("query")
    args = p.parse_args(argv)
    if args.cmd == "add":
        return cmd_add(args.query)
    if args.cmd == "compare":
        return cmd_compare(args.cache, args.runs)
    entries = parse_corpus(CORPUS.read_text(encoding="utf-8"))
    return (cmd_fetch if args.cmd == "fetch" else cmd_scan)(args.cache, entries)


if __name__ == "__main__":
    sys.exit(main())
