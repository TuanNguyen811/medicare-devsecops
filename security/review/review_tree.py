"""The tree the AI Security Agent reviews on CI (standard library only).

    python3 -I security/review/review_tree.py DEST      # run from the PR checkout

DEST becomes a detached git worktree of HEAD without what is not code under review:
- benchmark/ (scenarios, their expected findings, earlier results);
- docs/, except docs/security-requirements.md (the business rules the agent is given);
- every README.md (project write-ups, which summarise the benchmark).

The files are removed with `git rm`, so they are gone from the index too: the agent's tools,
which list `git ls-files`, cannot see them, not even by name. The PR's diff is computed from
commits and is unchanged. Exit code 0 on success; the agent step then runs `secagent --repo DEST`.
"""

from __future__ import annotations

import posixpath
import subprocess
import sys
from pathlib import Path

KEEP = frozenset({"docs/security-requirements.md"})


def hidden(path: str) -> bool:
    """Whether a repository path is left out of the agent's tree."""
    if path in KEEP:
        return False
    return (path.startswith(("benchmark/", "docs/"))
            or posixpath.basename(path) == "README.md")


def _git(*args: str, cwd: Path, data: bytes | None = None) -> bytes:
    return subprocess.run(["git", "-c", "core.quotePath=false", *args], cwd=cwd, input=data,
                          check=True, capture_output=True).stdout


def build(repo: Path, dest: Path) -> list[str]:
    """Create the review tree at dest from repo's HEAD; return the paths left out."""
    _git("worktree", "add", "--quiet", "--detach", str(dest), "HEAD", cwd=repo)
    tracked = [p for p in _git("ls-files", "-z", cwd=dest).decode("utf-8").split("\0") if p]
    gone = sorted(p for p in tracked if hidden(p))
    if gone:
        _git("rm", "-q", "--pathspec-from-file=-", "--pathspec-file-nul",
             cwd=dest, data="\0".join(gone).encode("utf-8"))
    return gone


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print(__doc__.splitlines()[2].strip(), file=sys.stderr)
        return 2
    gone = build(Path.cwd(), Path(args[0]))
    print(f"review tree: {args[0]} ({len(gone)} files left out)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
