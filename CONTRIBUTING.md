# Contributing

Thanks for helping make AI agents safer! The project is small and has no dependencies on purpose. Here is how it fits together.

## Architecture

```
discovery.py   find candidate files (project walk + known user-level paths)
parsers.py     load JSON/JSONC/TOML, normalise every client's format into McpServer objects
rules/         one module per area; each check is  ScanTarget -> Iterable[Finding]
  catalog.py   every Rule (id, default severity, summary, remediation)
  __init__.py  CHECKS registry
scanner.py     runs discovery -> parsing -> all checks, filters and sorts
report.py      text / JSON / SARIF output
cli.py         argument parsing, exit codes
```

## Adding a rule

1. **Research the attack.** Link a writeup, CVE, or doc in your PR. Every rule should map to a real risk.
2. Add a `Rule` to `rules/catalog.py` with the **next unused ID** (never reuse IDs), then add it to `ALL_RULES`.
3. Write the check in the right module (or a new one):
   ```python
   def check_my_thing(target: ScanTarget) -> Iterator[Finding]:
       if target.kind != FileKind.CONFIG:
           return
       for s in target.servers:
           if ...:
               yield make(MY_RULE, target, f"Server '{s.name}' does X", line=target.server_line(s.name), server=s.name)
   ```
4. Register it in `rules/__init__.py` → `CHECKS`.
5. Add tests in `tests/test_rules.py`: **at least one true positive and one near-miss that must not fire**. False positives drive users away faster than missed findings.
6. Document it in the README rules table.

## Ground rules

- Never print a full secret. Use `redact()`.
- Never put real or realistic-looking credentials in the repo. Build them at runtime in tests (see `fake()` in `tests/conftest.py`).
- Keep zero runtime dependencies.

## Dev setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## Testing on real repositories

Unit tests use configs we wrote. `tools/realworld.py` runs your working copy of CanIScan on the real repositories listed in `tools/corpus.txt`, each pinned to a commit, and shows what a change did to their results:

```bash
python tools/realworld.py fetch     # download the corpus config files (again after editing corpus.txt)
python tools/realworld.py scan      # scan them and save the run; do it before and after your change
python tools/realworld.py compare   # findings and errors that appeared or disappeared (default: the last two runs)
```

A corpus line is `owner/repo@<full sha>`, then optional extra paths to scan (samples in places discovery doesn't look), then an optional `# comment`. `python tools/realworld.py add "QUERY"` runs one GitHub code search through `gh` and prints candidate lines to review; it never edits the corpus. The cache is `~/.cache/caniscan-realworld` (or `$XDG_CACHE_HOME`, or `--cache DIR`), with saved runs in `runs/`. Use the venv's Python: on Python < 3.11 without `tomli`, TOML files only produce errors.

**Safety:** some entries are malware samples. Never open the cache folder in an editor (VS Code would offer to run their tasks) or point an agent at it, and never run anything in it. Only files that look like agent configs or Markdown are downloaded, and symlinks are checked out as plain files.

## The website

`site/` is the website: a static page that downloads a repository's agent files and scans them in the browser with this package, through [Pyodide](https://pyodide.org). Every push to `main` publishes it.

```bash
python site/build.py                  # builds _site/ (downloads Pyodide once and checks its sha256)
node site/smoke.mjs                   # runs the built scanner on the demo project
python -m http.server -d _site        # try it on http://localhost:8000
```

- Text from scanned files is hostile. In `app.js` it may only reach the page as text, never as HTML.
- A scan that isn't complete must end in an error, never in "no issues found".
- The package has to run without dependencies, threads or subprocesses there. `remote.py` is only used to check the URL.

## Releasing

Release tags (`v*`) are **immutable**. The `protect-release-tags` ruleset blocks moving and deleting them, with no bypass, so users can trust that a tag always means the same code. A wrong tag is never fixed in place: release the next version instead. There is no floating major tag (`v0`); users pin a commit SHA.

1. Bump the version in a pull request and merge it.
2. Tag the merged commit and push the tag:
   ```bash
   git fetch origin && git merge-base --is-ancestor <sha> origin/main   # must succeed: the commit is on main
   git tag -a vX.Y.Z <sha> -m vX.Y.Z
   git push origin vX.Y.Z
   ```
3. Check that the rule is enforced: `git push origin :refs/tags/vX.Y.Z` must be **rejected** with `GH013`. If it isn't, push the tag again immediately and fix the ruleset.
4. Publish a GitHub release for the tag, with notes that list the commit SHA to pin. Publishing it runs `.github/workflows/release.yml`, which checks the tag, builds the package and uploads it to PyPI through [Trusted Publishing](https://docs.pypi.org/trusted-publishers/), so there is no PyPI token to store or leak. A version on PyPI can never be uploaded again: if something is wrong, release the next version.
5. Run the Website workflow (`gh workflow run pages.yml`), so the site's GitHub Action example names the new release.
