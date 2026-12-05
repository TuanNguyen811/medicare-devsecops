"""The AI agent's review tree on CI leaves out experiment data and project write-ups."""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "security" / "review"))
from review_tree import build, hidden, main  # noqa: E402


def git(*args: str, cwd: Path) -> str:
    return subprocess.run(["git", "-c", "core.quotePath=false", *args], cwd=cwd, check=True,
                          capture_output=True, text=True, encoding="utf-8").stdout


@pytest.mark.parametrize("path,out", [
    ("benchmark/scenarios/S01-x/ground_truth.yaml", True),
    ("benchmark/results/pr/r1/prs.json", True),
    ("docs/benchmark-results.md", True),
    ("docs/specs/design.md", True),
    ("docs/security-requirements.md", False),
    ("README.md", True),
    ("infra/README.md", True),
    ("app/medicare/main.py", False),
    ("infra/terraform/main.tf", False),
    ("agent/src/secagent/cli.py", False),
    ("benchmarks.md", False),
    ("app/docs/x.md", False),
])
def test_hidden(path, out):
    assert hidden(path) is out


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    files = {
        "app/main.py": "print('app')\n",
        "infra/README.md": "S10: bucket public\n",
        "infra/main.tf": "resource {}\n",
        "README.md": "benchmark results\n",
        "docs/security-requirements.md": "R-01\n",
        "docs/specs/design.md": "S01 SQLi\n",
        "benchmark/scenarios/S01/ground_truth.yaml": "answer\n",
        "benchmark/results/runs/x/report.json": "{}\n",
        "tên có dấu/README.md": "x\n",
    }
    for rel, text in files.items():
        (r / rel).parent.mkdir(parents=True, exist_ok=True)
        (r / rel).write_text(text, encoding="utf-8")
    git("init", "-q", cwd=r)
    git("add", "-A", cwd=r)
    git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "c", cwd=r)
    return r


def test_build_leaves_out_files_and_index_entries(repo, tmp_path):
    dest = tmp_path / "review"
    gone = build(repo, dest)
    assert gone == sorted(["README.md", "benchmark/results/runs/x/report.json",
                           "benchmark/scenarios/S01/ground_truth.yaml", "docs/specs/design.md",
                           "infra/README.md", "tên có dấu/README.md"])
    listed = set(git("ls-files", cwd=dest).splitlines())
    others = git("ls-files", "--others", "--exclude-standard", cwd=dest).splitlines()
    assert listed == {"app/main.py", "infra/main.tf", "docs/security-requirements.md"}
    assert others == []
    assert not (dest / "benchmark").exists() and not (dest / "README.md").exists()
    # The checkout the workflow runs from is untouched.
    assert (repo / "benchmark/scenarios/S01/ground_truth.yaml").is_file()
    # Commits are shared: the PR diff is the same from the review tree.
    assert git("rev-parse", "HEAD", cwd=dest) == git("rev-parse", "HEAD", cwd=repo)


def test_main_usage(capsys):
    assert main([]) == 2


def test_this_repository(tmp_path):
    """On this repository: nothing of the benchmark, and the rules the agent reads never point
    at it."""
    dest = tmp_path / "review"
    try:
        build(ROOT, dest)
        listed = git("ls-files", cwd=dest).splitlines()
        assert listed and not [p for p in listed if hidden(p)]
        rules = (dest / "docs/security-requirements.md").read_text(encoding="utf-8").lower()
        assert "benchmark" not in rules and "ground_truth" not in rules
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(dest)], cwd=ROOT,
                       capture_output=True, check=False)
