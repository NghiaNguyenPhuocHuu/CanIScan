"""Build the website into a folder: python site/build.py [OUT]   (default: _site)

Then try it with: python -m http.server -d _site
"""

import hashlib
import html
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

SITE = Path(__file__).resolve().parent
ROOT = SITE.parent
# To update: change the version, then copy the new sha256 from the GitHub release page.
PYODIDE = "314.0.8"
PYODIDE_SHA256 = "ff3e5f9d9bc8e98ff30b99515535fc24d375994f47a978c61975d653e162ca37"
PYODIDE_URL = f"https://github.com/pyodide/pyodide/releases/download/{PYODIDE}/pyodide-core-{PYODIDE}.tar.bz2"
PYODIDE_FILES = ("pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json")


def pyodide_archive() -> Path:
    path = SITE / ".cache" / f"pyodide-core-{PYODIDE}.tar.bz2"
    if not path.exists():
        path.parent.mkdir(exist_ok=True)
        with urllib.request.urlopen(PYODIDE_URL, timeout=120) as response:
            path.write_bytes(response.read())
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != PYODIDE_SHA256:
        path.unlink()
        raise SystemExit(f"Pyodide checksum mismatch: expected {PYODIDE_SHA256}, got {digest}")
    return path


def action_snippet(readme: str) -> str:
    """The README's GitHub Action example, pinned to the newest release tag."""
    # Not the README's own version: a release pull request names a tag that doesn't exist yet.
    ref = subprocess.run(["git", "for-each-ref", "--sort=-v:refname", "--count=1",
                          "--format=%(refname:short) %(objectname) %(*objectname)", "refs/tags/v*"],
                         cwd=ROOT, check=True, capture_output=True, text=True).stdout.split()
    if not ref:
        raise SystemExit("no release tag found: fetch the tags first (git fetch --tags)")
    block = next(b for b in re.findall(r"```yaml\n(.*?)```", readme, re.S) if "CanIScan@" in b)
    # An annotated tag lists its own ID first and the commit last.
    return re.sub(r"CanIScan@<full-commit-sha> # v[\d.]+", f"CanIScan@{ref[-1]} # {ref[0]}", block)


def build(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for name in ("app.js", "style.css", "icon.svg", "scan_web.py"):
        shutil.copy(SITE / name, out)
    shutil.copy(ROOT / "examples" / "make_demo.py", out)
    page = (SITE / "index.html").read_text(encoding="utf-8")
    snippet = action_snippet((ROOT / "README.md").read_text(encoding="utf-8"))
    (out / "index.html").write_text(page.replace("{{ACTION}}", html.escape(snippet)), encoding="utf-8")

    package = out / "package"
    shutil.rmtree(package, ignore_errors=True)
    shutil.copytree(ROOT / "src" / "caniscan", package / "caniscan", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.make_archive(str(out / "caniscan"), "zip", package)
    shutil.rmtree(package)

    (out / "pyodide").mkdir(exist_ok=True)
    with tarfile.open(pyodide_archive()) as tar:
        for name in PYODIDE_FILES:
            (out / "pyodide" / name).write_bytes(tar.extractfile(f"pyodide/{name}").read())


if __name__ == "__main__":
    out = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "_site")
    build(out)
    print(f"built {out}")
