"""Step-by-step log of what the agent does, on stderr (modes `cli` and `ci`).

On GitHub Actions (mode `ci`) each review session is a collapsible group of the job log.
Everything printed comes from the PR or the model: it is redacted, put on one line and never
starts a line, so it cannot inject a workflow command (`::...::`) into the runner.
"""

from __future__ import annotations

import functools
import json
import re
import sys
from collections import Counter
from collections.abc import Callable, Iterable

from secagent.config import Settings
from secagent.context.redact import redact
from secagent.context.sarif import Cluster
from secagent.models import ReportEntry
from secagent.stages import Prepared

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_NOTE = re.compile(r"^\[([^\]]{1,200})\]")
STEPS = 4

# What each read tool does, as the log shows it.
TOOL_ACTIONS = {
    "get_diff": "xem diff của PR",
    "read_file": "đọc file",
    "search_code": "tìm trong mã nguồn",
    "list_files": "liệt kê file",
    "list_findings": "xem danh sách cụm phát hiện",
    "get_finding": "xem chi tiết một cụm",
    "list_routes": "liệt kê route FastAPI",
    "get_function": "đọc mã một hàm",
    "find_callers": "tìm nơi gọi hàm",
    "get_dependency_usage": "tra phiên bản và nơi dùng thư viện",
    "read_security_requirements": "đọc quy tắc bảo mật nghiệp vụ",
}


def one_line(text: object, limit: int = 200) -> str:
    """Redacted, control characters removed, whitespace collapsed, at most `limit` chars."""
    flat = " ".join(_CONTROL.sub(" ", redact(str(text))).split())
    return flat if len(flat) <= limit else flat[:limit - 1] + "…"


def _arguments(raw: str) -> dict:
    try:
        value = json.loads(raw or "{}")
    except ValueError:
        return {"?": raw}
    return value if isinstance(value, dict) else {"?": raw}


def _listing(items: Iterable[str], shown: int = 6) -> str:
    items = list(items)
    text = ", ".join(items[:shown])
    return text + (f" (+{len(items) - shown})" if len(items) > shown else "")


def _safe(method):
    """The log is a convenience: a failure in it stops the log, never the review."""

    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        if not self.enabled:
            return None
        try:
            return method(self, *args, **kwargs)
        except Exception as exc:
            self.enabled = False
            if self._open:
                self._write("::endgroup::")
                self._open = False
            self._write(f"  (dừng nhật ký từng bước: {type(exc).__name__})")
            return None

    return wrapper


class Progress:
    def __init__(self, mode: str, write: Callable[[str], None] | None = None) -> None:
        self.enabled = mode in ("cli", "ci")
        self.groups = mode == "ci"  # GitHub Actions log groups
        self._write = write or (lambda text: print(text, file=sys.stderr, flush=True))
        self._open = False
        self._review_started = False

    # --- output ----------------------------------------------------------------------------

    def _line(self, text: str) -> None:
        if self.enabled:
            self._write(text)

    def _step(self, number: int, title: str) -> None:
        self._end_group()
        self._line(f"▶ Bước {number}/{STEPS} · {title}")

    def _group(self, title: str) -> None:
        self._end_group()
        if self.groups:
            self._line(f"::group::{one_line(title, 160)}")
            self._open = True
        else:
            self._line(f"  ── {title}")

    def _end_group(self) -> None:
        if self._open:
            self._line("::endgroup::")
            self._open = False

    @_safe
    def close(self) -> None:
        self._end_group()

    # --- stages ----------------------------------------------------------------------------

    @_safe
    def prepared(self, prep: Prepared, settings: Settings) -> None:
        self._step(1, "Chuẩn bị ngữ cảnh cho AI")
        changed = sorted(prep.diff.changed)
        self._line(f"  PR thay đổi {len(changed)} file: {one_line(_listing(changed), 300)}")
        tools = Counter(f.tool for f in prep.findings)
        by_tool = ", ".join(f"{tool} {n}" for tool, n in sorted(tools.items()))
        self._line(f"  Đọc SARIF: {len(prep.findings)} phát hiện ({by_tool or 'không có'}); "
                   f"{len(prep.relevant)} nằm trong file thay đổi")
        if prep.sarif_errors:
            self._line(f"  ⚠ {len(prep.sarif_errors)} file SARIF không đọc được: "
                       f"{one_line(_listing(prep.sarif_errors, 3), 300)}")
        self._line(f"  Gom thành {len(prep.clusters)} cụm (cùng file, cách nhau ≤ 3 dòng, "
                   "cùng nhóm CWE)")
        if prep.secret_lines:
            self._line(f"  Che các dòng chứa secret ở {len(prep.secret_lines)} file trước khi "
                       "đưa cho AI")
        rules = "có" if prep.requirements else "không"
        self._line(f"  Quy tắc bảo mật nghiệp vụ: {rules}")
        self._line(f"  LLM: {one_line(settings.provider, 40)} · {one_line(settings.model, 80)} · "
                   f"chiến lược {settings.strategy} · tối đa {settings.time_budget_s:.0f} s")

    @_safe
    def event(self, kind: str, data: dict) -> None:
        """Sink for run_review's events."""
        if kind == "session":
            self._session(data)
        elif kind == "llm":
            self._llm(data)
        elif kind == "tool":
            self._tool(data)
        elif kind == "force":
            self._line(f"  ⏱ Hết số lượt cho phép: yêu cầu AI nộp ngay kết luận cho "
                       f"{_listing(data['missing'], 10) or 'các cụm còn lại'}")
        elif kind == "ask_missing":
            self._group(f"Hỏi lại AI các cụm chưa có kết luận: {_listing(data['missing'], 10)}")

    def _session(self, data: dict) -> None:
        if not self._review_started:
            self._review_started = True
            self._step(2, f"AI review ({data['total']} phiên, mỗi phiên một nhóm cụm)")
        ids = _listing((c["id"] for c in data["clusters"]), 8) or "không có cụm"
        hunt = " · săn thêm lỗ hổng mới" if data["hunt"] else ""
        self._group(f"Phiên {data['index']}/{data['total']} · {ids}{hunt} · "
                    f"tối đa {data['limit']} lượt gọi LLM")
        for c in data["clusters"]:
            self._line(f"  {c['id']:<4} {c['severity']:<8} {one_line(_listing(c['rules'], 3))}"
                       f"  ({one_line(c['file'], 120)}:{c['line']})")

    def _llm(self, data: dict) -> None:
        tokens = f"{data['tokens_in']} token vào / {data['tokens_out']} token ra"
        if "turns" in data:  # claude-mcp: one Claude Code process ran the whole session
            self._line(f"  [Claude Code] {data['turns']} lượt · kết thúc: "
                       f"{one_line(data.get('subtype') or '?', 40)} · {tokens}")
            return
        calls = data["tool_calls"]
        action = (f"gọi {len(calls)} công cụ: {one_line(', '.join(calls), 200)}" if calls
                  else "trả lời bằng văn bản, không gọi công cụ")
        self._line(f"  [lượt {data['step']}/{data['limit']}] AI {action} · {tokens}")
        if data["content"].strip():
            self._line(f"      💭 {one_line(data['content'], 400)}")

    def _tool(self, data: dict) -> None:
        name, args = data["name"], _arguments(data["arguments"])
        mark = "✓" if data["ok"] else "✗"
        if not data["ok"]:
            self._line(f"      {mark} {one_line(name, 40)} → {one_line(data['result'], 200)}")
        elif name == "submit_verdict":
            extra = " · ".join(one_line(args[k], 30) for k in ("severity", "cwe")
                               if args.get(k))
            self._line(f"      {mark} Nộp kết luận {one_line(args.get('cluster_id'), 20)} = "
                       f"{one_line(args.get('verdict'), 20)} · độ tin cậy "
                       f"{one_line(args.get('confidence'), 10)} · {extra}")
            self._line(f"          lý do: {one_line(args.get('reasoning', ''), 300)}")
            cited = [f"{e.get('file', '?')}:{e.get('start_line', '?')}"
                     for e in args.get("evidence") or [] if isinstance(e, dict)]
            if cited:
                self._line(f"          bằng chứng: {one_line(_listing(cited, 4), 200)}")
            if args.get("exploit_scenario"):
                self._line(f"          khai thác: {one_line(args['exploit_scenario'], 200)}")
        elif name == "report_finding":
            first = (args.get("evidence") or [{}])[0]
            where = f"{first.get('file', '?')}:{first.get('start_line', '?')}"
            self._line(f"      {mark} Báo lỗ hổng mới: {one_line(args.get('title'), 120)} · "
                       f"{one_line(args.get('severity'), 20)} · {one_line(args.get('cwe'), 20)} "
                       f"· {one_line(where, 140)}")
        elif name == "finish" and data["result"].startswith("WARNING"):
            self._line("      ⚠ AI muốn kết thúc phiên nhưng còn cụm chưa có kết luận → "
                       "nhắc AI nộp tiếp")
        elif name == "finish":
            summary = one_line(args.get("summary", ""), 300)
            self._line(f"      {mark} Kết thúc phiên" + (f": {summary}" if summary else ""))
        else:
            shown = ", ".join(f"{k}={v}" for k, v in args.items())
            size = f" → {data['result_lines']} dòng" if "result_lines" in data else ""
            action = TOOL_ACTIONS.get(name, name)
            self._line(f"      {mark} {one_line(name, 40)} ({action}) "
                       f"{one_line(shown, 160)}{size}")

    @_safe
    def checking(self, missing: int) -> None:
        self._step(3, "Kiểm tra độ phủ và bằng chứng")
        if missing:
            self._line(f"  {missing} cụm chưa có kết luận → hỏi lại AI một lần")
        else:
            self._line("  Mọi cụm đều đã có kết luận của AI")

    @_safe
    def results(self, entries: list[ReportEntry], clusters: list[Cluster], judged: set[str],
                new_reported: int) -> None:
        self._end_group()
        self._line("  Đối chiếu từng bằng chứng (file, dòng, đoạn mã) với mã nguồn thật")
        kept = sum(e.source == "agent" for e in entries)
        if new_reported > kept:
            self._line(f"  {new_reported - kept} phát hiện mới trùng cụm có sẵn, bỏ qua")
        self._step(4, "Kết quả")
        cluster_of = {tuple(c.ids): c.id for c in clusters}
        for e in entries:
            cid = cluster_of.get(tuple(e.finding_ids), "mới")
            self._line(f"  {e.verdict:<12} {e.severity:<8} {cid:<4} {one_line(e.title, 100)}  "
                       f"({one_line(e.file, 120)}:{e.line})")
            note = _NOTE.match(e.reasoning)
            if cid != "mới" and cid not in judged:
                self._line("      ↳ AI chưa đưa ra kết luận, cần người review")
            elif note:  # the evidence check overrode the model's verdict
                self._line(f"      ↳ {one_line(note[1], 200)}")
