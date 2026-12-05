"""The benchmark as real pull requests: every scenario is a PR into main, scanned by the real
pipeline (pr-security.yml), reviewed once by secagent in the PR's own ai-security-agent job (LLM
through its API, repo variables LLM_PROVIDER / LLM_MODEL, secret LLM_API_KEY), and judged by the
real quality gate.

    uv run --project agent --with pyyaml==6.0.2 python benchmark/pr_bench.py run --tag T
    uv run --project agent --with pyyaml==6.0.2 python benchmark/evaluate.py \\
        --scan pr-T --select test --out benchmark/results/summary/pr-T-test

run keeps going until every selected scenario (default: test and dev, S00 with them) is
collected; it can be stopped and started again, and resumes from the files below.
- Open: the next PR "[Bench] <ID> · ..." (the scenario's patch on main) whenever fewer than
  --max-jobs Actions jobs are queued or running. State: results/pr/<T>/prs.json.
- Collect: once the PR's run has finished, its SARIF into results/scans/pr-<T>/<ID>/, what
  evaluate.py needs (common.scan_views on the PR's own commits), the real pipeline's decision
  (pipeline.json), and the agent's output (artifact agent-report) into
  results/runs/pr-<T>/C2/<ID>/rep1/.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

import common as runner
import scenario as sc

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
RESULTS = HERE / "results"
AGENT_JOB = "ai-security-agent"
POLL_S = 60


def _say(text: str) -> None:
    print(f"pr-bench: {text}", flush=True)


def sh(*cmd: str, cwd: Path = ROOT, check: bool = True) -> str:
    done = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8",
                          check=False)
    if check and done.returncode != 0:
        raise sc.ScenarioError(f"{' '.join(cmd[:4])}: {done.stderr.strip()[:300]}")
    return done.stdout


def gh_json(path: str):
    return json.loads(sh("gh", "api", path))


def repo_name() -> str:
    return sh("gh", "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner").strip()


def state_file(tag: str) -> Path:
    return RESULTS / "pr" / tag / "prs.json"


def load_state(tag: str) -> dict:
    path = state_file(tag)
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def save_state(tag: str, state: dict) -> None:
    path = state_file(tag)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")


# --- open ---------------------------------------------------------------------------------------


def open_prs(tag: str, spec: str) -> None:
    state, repo = load_state(tag), repo_name()
    sh("git", "fetch", "--quiet", "origin", "main")
    base = sh("git", "rev-parse", "origin/main").strip()
    work = Path(tempfile.mkdtemp(prefix="pr-bench-"))
    tree = work / "tree"
    try:
        sh("git", "worktree", "add", "--quiet", "--detach", str(tree), base)
        for s in sc.select(spec):
            if s.id in state:
                continue
            branch = f"bench/{tag}/{s.dir.name.lower()}"
            sh("git", "checkout", "--quiet", "--detach", base, cwd=tree)
            text = s.patch_text()
            if text:
                subprocess.run(["git", "apply", "--index", "--whitespace=nowarn", "-"], cwd=tree,
                               input=text.encode("utf-8"), check=True)
            sh("git", "commit", "--quiet", "--allow-empty", "-m", s.commit_message, "-m",
               "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>", cwd=tree)
            head = sh("git", "rev-parse", "HEAD", cwd=tree).strip()
            sh("git", "push", "--quiet", "--force", "origin", f"HEAD:refs/heads/{branch}", cwd=tree)
            body = (f"PR của bộ benchmark (kịch bản {s.id}, loại {s.kind}, tập {s.split}). "
                    "Pipeline và AI Security Agent chạy như với một PR thật; kết quả được chấm "
                    "theo đáp án của kịch bản. **Không merge.**\n\n"
                    "🤖 Generated with [Claude Code](https://claude.com/claude-code)")
            url = sh("gh", "pr", "create", "--repo", repo, "--base", "main", "--head", branch,
                     "--title", f"[Bench] {s.id} · {s.commit_message}", "--body", body).strip()
            state[s.id] = {"pr": int(url.rsplit("/", 1)[1]), "branch": branch, "base": base,
                           "head": head, "kind": s.kind, "split": s.split}
            save_state(tag, state)
            _say(f"{s.id} → {url}")
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(tree)], cwd=ROOT,
                       capture_output=True, check=False)
        subprocess.run(["git", "worktree", "prune"], cwd=ROOT, capture_output=True, check=False)
        shutil.rmtree(work, ignore_errors=True)


# --- collect -------------------------------------------------------------------------------------


def gh_retry(path: str, tries: int = 5):
    """gh api with retries: one failed poll must not stop a long run."""
    for attempt in range(tries):
        try:
            return gh_json(path)
        except (sc.ScenarioError, json.JSONDecodeError) as exc:
            if attempt == tries - 1:
                raise
            _say(f"gh api failed ({str(exc)[:120]}); retrying")
            time.sleep(30 * (attempt + 1))
    raise AssertionError("unreachable")


def pr_run(repo: str, info: dict) -> dict | None:
    """The latest PR Security run of this PR's head commit."""
    runs = gh_retry(f"repos/{repo}/actions/runs?event=pull_request&head_sha={info['head']}"
                    "&per_page=20")["workflow_runs"]
    mine = [r for r in runs if r.get("path", "").endswith("pr-security.yml")
            and any(p["number"] == info["pr"] for p in r.get("pull_requests") or [])]
    return max(mine, key=lambda r: r["id"]) if mine else None


def _jobs(repo: str, run_id: int) -> list[dict]:
    return gh_retry(f"repos/{repo}/actions/runs/{run_id}/jobs?per_page=100")["jobs"]


def _rundir(tag: str, sid: str) -> Path:
    return RESULTS / "runs" / f"pr-{tag}" / "C2" / sid / "rep1"


def _scrub(text: str) -> str:
    """Committed results must not carry this machine's paths (home and repo)."""
    for path in (ROOT, Path.home()):
        text = text.replace(str(path), "~" if path == Path.home() else "<repo>")
        text = text.replace(path.as_posix(), "~" if path == Path.home() else "<repo>")
    return text


def _scrub_tree(folder: Path) -> None:
    for path in folder.rglob("*"):
        if path.is_file() and path.suffix in (".json", ".jsonl", ".md", ".txt", ".sarif",
                                              ".log"):
            text = path.read_bytes().decode("utf-8", errors="replace")
            path.write_bytes(_scrub(text).encode("utf-8"))


def _agent_exit(repo: str, run_id: int) -> int | None:
    raw = Path(tempfile.mkdtemp(prefix="pr-bench-agent-"))
    try:
        sh("gh", "run", "download", str(run_id), "--repo", repo, "--dir", str(raw), "--name",
           "agent-report", check=False)
        exit_file = raw / "agent-exit"
        return int(exit_file.read_text().strip()) if exit_file.is_file() else None
    finally:
        shutil.rmtree(raw, ignore_errors=True)


def _collect_agent(tag: str, sid: str, info: dict, run: dict, repo: str, bench: str) -> int:
    """The agent's output of the PR's run (artifact agent-report) and timing.json; returns the
    agent's exit code (2 or missing = the gate fell back to traditional)."""
    rundir = _rundir(tag, sid)
    if rundir.exists():
        shutil.rmtree(rundir)
    rundir.mkdir(parents=True)
    sh("gh", "run", "download", str(run["id"]), "--repo", repo, "--dir", str(rundir), "--name",
       "agent-report", check=False)
    exit_file = rundir / "agent-exit"
    code = int(exit_file.read_text().strip()) if exit_file.is_file() else 2
    report = rundir / "report.json"
    meta = (json.loads(report.read_text(encoding="utf-8")).get("meta") or {}
            if report.is_file() else {})
    _scrub_tree(rundir)
    (rundir / "timing.json").write_text(json.dumps({
        "config": "C2", "scenario": sid, "rep": 1, "scan": f"pr-{tag}", "pr": info["pr"],
        "run": run["id"], "run_attempt": run.get("run_attempt"), "base": info["base"],
        "head": info["head"], **runner.agent_version(info["head"]), "bench_commit": bench,
        "exit": code, "wall_s": meta.get("duration_s"),
        "finished_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }, indent=2), encoding="utf-8")
    return code


def _collect_one(tag: str, sid: str, info: dict, run: dict, gate, repo: str) -> bool:
    """Scanner views and the real pipeline decision of a finished run; False when skipped."""
    dest = RESULTS / "scans" / f"pr-{tag}" / sid
    raw = Path(tempfile.mkdtemp(prefix="pr-bench-raw-"))
    try:
        sh("gh", "run", "download", str(run["id"]), "--repo", repo, "--dir", str(raw),
           "--pattern", "sarif-*")
        dest.mkdir(parents=True, exist_ok=True)
        for path in raw.rglob("*.sarif"):
            shutil.copy(path, dest / path.name)
    finally:
        shutil.rmtree(raw, ignore_errors=True)
    missing = [t for t in (*runner.SCANNERS, "zap") if not (dest / f"{t}.sarif").is_file()]
    if missing:
        _say(f"{sid}: missing SARIF {missing}; not collected (re-run the PR's workflow)")
        return False
    (dest / "scenario.json").write_text(json.dumps(
        {"id": sid, "base": info["base"], "head": info["head"], "pr": info["pr"],
         "run": run["id"]}, indent=2), encoding="utf-8")
    runner.scan_views(dest, gate)
    conclusions = {j["name"]: j["conclusion"] for j in _jobs(repo, run["id"])}
    agent_exit = _agent_exit(repo, run["id"])
    (dest / "pipeline.json").write_text(json.dumps({
        "pr": info["pr"], "run": run["id"], "run_attempt": run.get("run_attempt"),
        "agent_exit": agent_exit, "quality_gate": conclusions.get("quality-gate"),
        "blocked": conclusions.get("quality-gate") != "success",
        "jobs": conclusions}, indent=2), encoding="utf-8")
    _say(f"{sid}: collected (agent exit {agent_exit}, gate {conclusions.get('quality-gate')})")
    return True


# --- run: everything, throttled on Actions jobs ---------------------------------------------


def active_jobs(repo: str) -> int:
    """Jobs queued or running in the whole repository (every workflow)."""
    count = 0
    for status in ("in_progress", "queued"):
        runs = gh_retry(f"repos/{repo}/actions/runs?status={status}&per_page=100")
        for r in runs["workflow_runs"]:
            count += sum(1 for j in _jobs(repo, r["id"])
                         if j["status"] in ("queued", "in_progress"))
    return count


def run_all(tag: str, spec: str, max_jobs: int) -> None:
    """Open the next PR whenever fewer than `max_jobs` Actions jobs are queued or running, and
    collect each PR once its run has finished."""
    ids, repo = _ids(spec), repo_name()
    gate = runner.load_gate()
    # The benchmark tool's own commit, so a run can be traced to the harness that collected it.
    bench = sh("git", "rev-parse", "HEAD").strip()
    scans = RESULTS / "scans" / f"pr-{tag}"
    finished = {sid for sid in ids if (scans / sid / "pipeline.json").is_file()}
    uncollected: list[str] = []
    while len(finished) < len(ids):
        state = load_state(tag)
        for sid in [s for s in ids if s in state and s not in finished]:
            info = state[sid]
            run = pr_run(repo, info)
            if run is None or run["status"] != "completed":
                continue
            code = _collect_agent(tag, sid, info, run, repo, bench)
            if not _collect_one(tag, sid, info, run, gate, repo):
                uncollected.append(sid)  # evaluate.py will refuse to score without it
            _say(f"{sid}: agent exit {code}")
            finished.add(sid)
        pending = [s for s in ids if s not in state]
        if pending and active_jobs(repo) < max_jobs:
            open_prs(tag, pending[0])
        _say(f"progress: {len(finished)}/{len(ids)} collected, {len(pending)} not opened")
        if len(finished) < len(ids):
            time.sleep(POLL_S)
    if uncollected:
        raise sc.ScenarioError(f"not collected (missing SARIF): {', '.join(uncollected)}")


def _ids(spec: str) -> list[str]:
    ids: list[str] = []
    for part in spec.split(","):
        ids += [s.id for s in sc.select(part.strip()) if s.id not in ids]
    return ids


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("command", choices=("run",))
    ap.add_argument("--tag", required=True, help="names the branches and the result folders")
    ap.add_argument("--select", default="test,dev",
                    help="scenarios, comma-separated (IDs or test/dev; S00 comes with them)")
    ap.add_argument("--max-jobs", type=int, default=30,
                    help="open the next PR while fewer Actions jobs are queued or running")
    args = ap.parse_args(argv)
    try:
        run_all(args.tag, args.select, args.max_jobs)
    except sc.ScenarioError as exc:
        _say(str(exc))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
