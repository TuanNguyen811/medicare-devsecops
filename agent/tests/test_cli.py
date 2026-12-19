import json
import subprocess
import sys

from fakes import REPO_ROOT, ScriptedLLM, call, commit_all, git, miniapp_repo, reply, write_files

from secagent.cli import main
from secagent.llm.base import LLMError
from secagent.models import Report
from secagent.report.markdown import MARKER

SERVICE = "app/medicare/demo/service.py"
VULN = "    return db.execute(text(f\"SELECT * FROM items WHERE name = '{q}'\"))"
FIX_TEXT = "Dùng bind parameter: text(\"... WHERE name = :q\") với tham số q"
GATE = REPO_ROOT / "security" / "gate" / "gate.py"


def sarif(tool, rule, file, line, score=None, cwe="CWE-89", message="finding") -> dict:
    props = {"tags": [f"{cwe}: weakness"]}
    if score:
        props["security-severity"] = score
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": tool, "rules": [{"id": rule, "properties": props}]}},
        "results": [{"ruleId": rule, "level": "error", "message": {"text": message},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": file},
                                                         "region": {"startLine": line}}}]}]}]}


def scenario(tmp_path, score=None):
    repo = miniapp_repo(tmp_path)
    base = git(repo, "rev-parse", "HEAD")
    text = (repo / SERVICE).read_text(encoding="utf-8") + f"\n\ndef search(db, q: str):\n{VULN}\n"
    write_files(repo, {SERVICE: text})
    head = commit_all(repo, "tìm kiếm")
    line = text.splitlines().index(VULN) + 1
    sarif_dir = tmp_path / "sarif"
    sarif_dir.mkdir()
    (sarif_dir / "semgrep.sarif").write_text(json.dumps(
        sarif("semgrep", "medicare.sqlalchemy-text-fstring", SERVICE, line)))
    (sarif_dir / "codeql.sarif").write_text(json.dumps(
        sarif("codeql", "py/sql-injection", SERVICE, line, score=score)))
    return repo, base, head, sarif_dir, line


def argv(repo, base, head, sarif_dir, out, mode="ci"):
    return ["--mode", mode, "--repo", str(repo), "--base", base, "--head", head,
            "--sarif-dir", str(sarif_dir), "--requirements", "docs/security-requirements.md",
            "--out", str(out)]


def verdict(line: int, v="TP", snippet="return db.execute(") -> dict:
    return {"cluster_id": "F1", "verdict": v, "confidence": 0.95, "severity": "HIGH",
            "cwe": "CWE-89", "owasp": "A05", "reasoning": "q ghép thẳng vào câu SQL",
            "evidence": [{"file": SERVICE, "start_line": line, "end_line": line,
                          "snippet": snippet}],
            "exploit_scenario": "q = ' OR 1=1 --",
            "fix": {"description": FIX_TEXT}}


def scripted(line: int, v="TP") -> ScriptedLLM:
    return ScriptedLLM([
        reply(call("read_file", path=SERVICE, start_line=line - 1, end_line=line)),
        reply(call("submit_verdict", **verdict(line, v)), call("finish", summary="xong")),
    ])


def run_main(args, llm=None, env=None):
    return main(args, llm_factory=(lambda s: llm) if llm else None,
                env={"LLM_API_KEY": "k-test"} if env is None else env)


def gate(sarif_dir, out, *extra):
    return subprocess.run([sys.executable, str(GATE), "--sarif-dir", str(sarif_dir), "--mode",
                           "ai-assisted", "--report", str(out / "report.json"),
                           "--agent-exit", "0", *extra],
                          capture_output=True, text=True, encoding="utf-8", check=False)


def test_cli_end_to_end_writes_contract_outputs(tmp_path):
    repo, base, head, sarif_dir, line = scenario(tmp_path)
    out = tmp_path / "out"
    assert run_main(argv(repo, base, head, sarif_dir, out), scripted(line)) == 0
    for name in ("report.json", "report.md", "agent.sarif", "trace.jsonl", "review.json"):
        assert (out / name).is_file(), name
    report = Report.model_validate_json((out / "report.json").read_text(encoding="utf-8"))
    (entry,) = report.findings
    assert entry.finding_ids == sorted([
        f"codeql:py/sql-injection:{SERVICE}:{line}",
        f"semgrep:medicare.sqlalchemy-text-fstring:{SERVICE}:{line}"])
    assert entry.verdict == "TP" and entry.fix.description == FIX_TEXT
    assert (report.meta.llm_calls, report.meta.model, report.meta.tokens_in) == (
        2, "claude-opus-5-5", 200)
    review = json.loads((out / "review.json").read_text(encoding="utf-8"))
    assert review["comments"][0]["line"] == line and FIX_TEXT in review["comments"][0]["body"]


def test_report_drives_the_gate(tmp_path):
    repo, base, head, sarif_dir, line = scenario(tmp_path)
    out = tmp_path / "out"
    run_main(argv(repo, base, head, sarif_dir, out), scripted(line, "TP"))
    assert gate(sarif_dir, out).returncode == 1
    out_fp = tmp_path / "out-fp"
    run_main(argv(repo, base, head, sarif_dir, out_fp), scripted(line, "FP"))
    assert gate(sarif_dir, out_fp).returncode == 0, gate(sarif_dir, out_fp).stdout
    repo2, base2, head2, sarif2, line2 = scenario(tmp_path / "crit", score="9.8")
    out_crit = tmp_path / "out-crit"
    run_main(argv(repo2, base2, head2, sarif2, out_crit), scripted(line2, "FP"))
    assert gate(sarif2, out_crit).returncode == 1
    assert gate(sarif2, out_crit, "--labels", "security-reviewed").returncode == 0


def test_cli_exit_codes(tmp_path):
    repo, base, head, sarif_dir, _ = scenario(tmp_path)
    out = tmp_path / "no-key"
    assert run_main(argv(repo, base, head, sarif_dir, out), env={}) == 2
    assert not out.exists()
    out = tmp_path / "dead"
    assert run_main(argv(repo, base, head, sarif_dir, out),
                    ScriptedLLM([LLMError("APIConnectionError")])) == 2
    text = (out / "report.md").read_text(encoding="utf-8")
    assert text.startswith(MARKER) and "traditional" in text
    assert not (out / "report.json").exists()
    out = tmp_path / "partial"
    llm = ScriptedLLM([reply(call("read_file", path=SERVICE)), LLMError("RateLimitError")])
    assert run_main(argv(repo, base, head, sarif_dir, out), llm) == 0
    report = Report.model_validate_json((out / "report.json").read_text(encoding="utf-8"))
    assert [e.verdict for e in report.findings] == ["NEEDS_REVIEW"]
    assert report.meta.error == "RateLimitError"


def test_trace_and_report_never_contain_secret(tmp_path):
    key = "AKIA" + "Q" * 16
    repo = miniapp_repo(tmp_path)
    base = git(repo, "rev-parse", "HEAD")
    write_files(repo, {"app/sms.py": f'API = "{key}"\nsend = None\n'})
    head = commit_all(repo, "sms")
    sarif_dir = tmp_path / "sarif"
    sarif_dir.mkdir()
    (sarif_dir / "gitleaks.sarif").write_text(json.dumps(
        sarif("gitleaks", "aws-access-token", "app/sms.py", 1, cwe="CWE-798",
              message=f"aws-access-token has detected secret {key}")))
    llm = ScriptedLLM([
        reply(call("read_file", path="app/sms.py"), call("get_finding", cluster_id="F1"),
              call("get_diff")),
        reply(call("submit_verdict", cluster_id="F1", verdict="TP", confidence=1,
                   severity="HIGH", reasoning=f"Lộ khóa {key}",
                   evidence=[{"file": "app/sms.py", "start_line": 1, "end_line": 1}]),
              call("finish")),
    ])
    out = tmp_path / "out"
    assert run_main(argv(repo, base, head, sarif_dir, out), llm) == 0
    for name in ("trace.jsonl", "report.json", "report.md", "agent.sarif"):
        assert key not in (out / name).read_text(encoding="utf-8"), name
    sent = json.dumps([c["messages"] for c in llm.calls], ensure_ascii=False)
    assert key not in sent and "Gitleaks" in sent


def test_cli_mode_streams_steps(tmp_path, capsys):
    repo, base, head, sarif_dir, line = scenario(tmp_path)
    assert run_main(argv(repo, base, head, sarif_dir, tmp_path / "out", mode="cli"),
                    scripted(line)) == 0
    err = capsys.readouterr().err
    assert "[lượt 1/" in err and "read_file" in err and "TP" in err
    assert "::group::" not in err  # groups are for the GitHub Actions log only


def test_ci_mode_logs_each_step_in_groups(tmp_path, capsys):
    repo, base, head, sarif_dir, line = scenario(tmp_path)
    assert run_main(argv(repo, base, head, sarif_dir, tmp_path / "out"), scripted(line)) == 0
    err = capsys.readouterr().err
    for text in ("Bước 1/4", "Bước 2/4", "Bước 3/4", "Bước 4/4", "2 phát hiện",
                 "Gom thành 1 cụm", "codeql:py/sql-injection", "[lượt 1/",
                 "read_file (đọc file)", "→ 2 dòng", "Nộp kết luận F1 = TP",
                 "lý do: q ghép thẳng vào câu SQL", "Kết thúc phiên: xong"):
        assert text in err, text
    assert err.count("::group::") == err.count("::endgroup::") == 1


def test_ci_log_cannot_inject_workflow_commands_or_leak_secrets(tmp_path, capsys):
    repo, base, head, sarif_dir, line = scenario(tmp_path)
    key = "AKIA" + "Q" * 16
    llm = ScriptedLLM([
        reply(call("read_file", path=SERVICE), content=f"xem\n::add-mask::x\r::error::{key}"),
        reply(call("submit_verdict", **{**verdict(line), "reasoning": "a\n::stop-commands::t"}),
              call("finish", summary="\n::endgroup::")),
    ])
    assert run_main(argv(repo, base, head, sarif_dir, tmp_path / "out"), llm) == 0
    lines = capsys.readouterr().err.splitlines()
    commands = [x for x in lines if x.lstrip().startswith("::")]
    assert commands == ["::group::" + commands[0].removeprefix("::group::"), "::endgroup::"]
    assert not any(key in x for x in lines)


def test_ci_log_shows_a_refused_finish(tmp_path, capsys):
    repo, base, head, sarif_dir, line = scenario(tmp_path)
    llm = ScriptedLLM([
        reply(call("finish", summary="sớm")),
        reply(call("submit_verdict", **verdict(line)), call("finish", summary="xong")),
    ])
    assert run_main(argv(repo, base, head, sarif_dir, tmp_path / "out"), llm) == 0
    err = capsys.readouterr().err
    assert "còn cụm chưa có kết luận" in err and "Kết thúc phiên: sớm" not in err
    assert "Kết thúc phiên: xong" in err


def test_progress_failure_does_not_fail_the_review(tmp_path, capsys, monkeypatch):
    from secagent.progress import Progress

    def boom(self, data):
        raise KeyError("x")

    monkeypatch.setattr(Progress, "_session", boom)
    repo, base, head, sarif_dir, line = scenario(tmp_path)
    out = tmp_path / "out"
    assert run_main(argv(repo, base, head, sarif_dir, out), scripted(line)) == 0
    err = capsys.readouterr().err
    assert "dừng nhật ký từng bước: KeyError" in err and "1 TP" in err
    assert Report.model_validate_json((out / "report.json").read_text("utf-8")).findings
