"""Download a GitHub repository to a temporary folder, so it can be scanned without cloning it yourself."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Tuple
from urllib.parse import unquote

TIMEOUT = 300  # seconds, per git command
_URL = re.compile(r"[a-z][a-z0-9+.-]*://", re.I)
# The query and fragment that browsers leave on copied links (?tab=readme-ov-file) are ignored.
_GITHUB = re.compile(r"https://(?:www\.)?github\.com/([\w-]+)/([\w.-]+?)(?:\.git)?(?:/tree/([^?#]+?))?/?(?:[?#].*)?",
                     re.I | re.A)
# Not a branch name, but refspec syntax or an option.
_BAD_REF = re.compile(r"^[-+]|[\s:*?^~\[\\\x00-\x1f\x7f]")
# Set when caniscan runs inside a git hook: git would then check out into the user's own repository.
_REPO_ENV = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY",
             "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_PREFIX", "GIT_SHALLOW_FILE")


class RemoteError(Exception):
    """The repository could not be downloaded. The message is safe to print."""


def is_url(arg: str) -> bool:
    return bool(_URL.match(arg))


def parse_url(url: str) -> Tuple[str, str]:
    """(owner/repo, branch, tag or commit). The error never repeats the URL: it may hold a password."""
    m = _GITHUB.fullmatch(url)
    ref = unquote(m.group(3) or "HEAD") if m else ""
    if not m or m.group(2) in (".", "..") or _BAD_REF.search(ref):
        raise RemoteError("unsupported URL: expected https://github.com/OWNER/REPO or "
                          "https://github.com/OWNER/REPO/tree/BRANCH")
    return f"{m.group(1)}/{m.group(2)}", ref


def _git(folder: Path, *args: str) -> None:
    env = {k: v for k, v in os.environ.items() if k not in _REPO_ENV}
    # Public repositories only: never ask for a login. An empty GIT_ASKPASS turns off GUI prompts.
    # LC_ALL: checkout() reads git's English error messages.
    env.update(LC_ALL="C", GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="", GCM_INTERACTIVE="never", GIT_LFS_SKIP_SMUDGE="1")
    # The user's saved login, global git hooks and submodule settings must not be used on an untrusted repository.
    cmd = ["git", "-c", "credential.helper=", "-c", f"core.hooksPath={os.devnull}", "-c", "submodule.recurse=false", "-C", str(folder), *args]
    subprocess.run(cmd, check=True, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT, env=env)


@contextmanager
def checkout(url: str) -> Iterator[Path]:
    """The files of the latest commit, in a folder that is deleted afterwards."""
    repo, ref = parse_url(url)
    with tempfile.TemporaryDirectory(prefix="caniscan-") as tmp:
        folder = Path(tmp).resolve()
        try:
            _git(folder, "init", "-q", "--template=")
            # shortcut: downloads every file of the commit; fetch only agent files if huge repos get too slow.
            _git(folder, "fetch", "-q", "--depth", "1", "--no-tags", "--no-recurse-submodules", "--",
                 f"https://github.com/{repo}.git", ref)
            _git(folder, "checkout", "-q", "--detach", "FETCH_HEAD")
        except FileNotFoundError:
            raise RemoteError("scanning a URL needs git, which was not found") from None
        except subprocess.TimeoutExpired:
            raise RemoteError(f"downloading {repo} timed out") from None
        except (subprocess.CalledProcessError, OSError) as exc:
            detail = (getattr(exc, "stderr", None) or b"").decode("utf-8", "replace").strip().splitlines()
            reason = detail[-1] if detail else str(exc)
            # GitHub asks for a login in both cases, so that nobody can find out which private repositories exist.
            if "could not read Username" in reason or reason.endswith("not found"):
                raise RemoteError(f"could not scan {repo} for privacy reasons: it is private (or doesn't exist), and "
                                  "only public repositories can be scanned by URL. If you have access, clone it and "
                                  "run caniscan on the folder.") from None
            raise RemoteError(f"could not download {repo}: {reason}") from None
        yield folder
