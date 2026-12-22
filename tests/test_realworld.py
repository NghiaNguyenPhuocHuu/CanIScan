"""tools/realworld.py: corpus parsing, which files are fetched, and run comparison (no network, no git)."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("realworld", ROOT / "tools" / "realworld.py")
rw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rw)

SHA = "a" * 40


def test_parse_corpus_reads_entries_extras_and_comments():
    text = f"# header\n\nowner/repo@{SHA}  # why\nx/y.z@{'b' * 40} a/tasks.json.orig b/c.json  # sample\n"
    assert rw.parse_corpus(text) == [("owner/repo", SHA, []), ("x/y.z", "b" * 40, ["a/tasks.json.orig", "b/c.json"])]


@pytest.mark.parametrize("line", [
    "owner/repo@abc123", f"owner/repo {SHA}", f"../repo@{SHA}", f"owner/repo@{SHA} ../x",
    f"owner/repo@{SHA} /etc/passwd", f"owner/repo@{SHA} C:\\x", f"owner/repo@{SHA} a/../../x",
])
def test_parse_corpus_rejects_bad_lines_with_line_number(line):
    with pytest.raises(ValueError, match=r"^corpus\.txt:3: "):
        rw.parse_corpus(f"# a\n\n{line}\n")


def test_wanted_follows_discovery():
    tree = [".claude/settings.json", "a/.vscode/tasks.json", "docs/x.md", "samples/evil.orig",
            "src/app.py", "node_modules/p/.mcp.json"]
    assert rw.wanted(tree, ["samples/evil.orig"]) == tree[:4]


def test_sparse_patterns_are_anchored_literals():
    assert rw.sparse_patterns(["weird[1]*.json", "a b/c.md", "bad\nname"]) == "/weird\\[1\\]\\*.json\n/a\\ b/c.md\n"


def _run(**repos):
    return {"repos": repos}


def _repo(findings=(), errors=()):
    return {"findings": [dict(rule_id=r, rule="name", severity="HIGH", path="p.json", line=ln, server=None,
                              message=m, evidence="e", remediation="fix") for r, ln, m in findings],
            "errors": list(errors)}


def test_compare_identical_runs_is_empty():
    run = _run(r=_repo([("CS001", 1, "m")], ["p: bad"]))
    assert rw.diff_runs(run, run) == []


def test_compare_shows_added_and_removed_findings_and_errors():
    a = _run(r=_repo([("CS001", 1, "old"), ("CS002", 2, "same")], ["p: bad"]))
    b = _run(r=_repo([("CS001", 1, "new"), ("CS002", 2, "same"), ("CS003", 5, "added")]))
    lines = rw.diff_runs(a, b)
    assert lines[0] == "r:"
    assert [ln[:2] for ln in lines[1:]] == ["- ", "+ ", "+ ", "- "]
    assert "'old'" in lines[1] and "'new'" in lines[2] and "CS003" in lines[3] and "p: bad" in lines[4]


def test_compare_does_not_count_a_repo_in_one_run_as_removed():
    a, b = _run(r=_repo(), gone=_repo([("CS001", 1, "m")])), _run(r=_repo(), new=_repo())
    assert rw.diff_runs(a, b) == ["only in A: gone", "only in B: new"]


def test_shipped_corpus_parses():
    assert rw.parse_corpus((ROOT / "tools" / "corpus.txt").read_text(encoding="utf-8"))
