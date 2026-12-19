# secagent: AI Security Agent

Agent tự xây dựng bằng Function Calling, dùng để review bảo mật Pull Request của MediCare HMS. Agent chạy **sau** các công cụ quét (Semgrep, CodeQL, Bandit, Trivy, Gitleaks, Checkov, zizmor, và ZAP cho DAST) và làm ba việc:

1. **Thẩm định** từng phát hiện của công cụ quét: `TP`, `FP` hoặc `NEEDS_REVIEW`, kèm lý do và bằng chứng trích từ mã nguồn.
2. **Săn thêm** lỗ hổng mà công cụ quét bỏ sót trong phần code PR thay đổi: phân quyền, IDOR, fail-open, vi phạm quy tắc R-01..R-19.
3. **Đề xuất cách sửa** bằng lời cho mỗi lỗi thật. Agent chỉ đọc, không sinh code: lập trình viên đọc báo cáo và tự sửa, quality gate chặn merge tới khi lỗi được xử lý.

Thiết kế nằm ở spec mục 5 (`docs/specs/2026-11-07-devsecops-ai-agent-design.md`). Giao diện với pipeline là Hợp đồng 2 (`docs/plans/2026-11-07-00-roadmap.md`).

## Cài đặt và chạy thử trên máy

```bash
cd agent && uv sync --locked          # Python 3.12, uv

# chạy từ gốc repo; sarif/ chứa file SARIF của các công cụ quét
export LLM_PROVIDER=anthropic LLM_MODEL=claude-sonnet-5-5 LLM_API_KEY=...
# thử không cần key: LLM_PROVIDER=claude-mcp (Claude Code đã đăng nhập trên máy)
uv run --project agent secagent --mode cli --repo . \
  --base origin/main --head HEAD --sarif-dir sarif --out out
```

`--mode cli` và `--mode ci` in ra stderr nhật ký từng bước (`secagent/progress.py`): chuẩn bị ngữ cảnh, mỗi lượt gọi LLM và công cụ AI dùng, từng kết luận kèm lý do, kiểm tra bằng chứng, bảng kết quả. Trên GitHub Actions (`ci`) mỗi phiên review là một nhóm thu gọn được của log job. Mọi chữ lấy từ PR hay từ model đều được che secret và dồn về một dòng, nên không chèn được lệnh workflow `::…::`. `--mode benchmark` chỉ in một dòng tóm tắt.

Muốn có SARIF trên máy, chạy `bash security/scan-local.sh sarif HEAD` (CodeQL chỉ chạy trên CI).

## Chế độ LLM

Chọn bằng `LLM_PROVIDER`. Cả bốn chế độ chạy chung một code agent (prompt, công cụ, các pha, báo cáo); chỉ lớp gọi LLM khác nhau. Gate chỉ đọc `report.json`, nên đổi chế độ không làm đổi cách gate xử lý.

Chế độ chính là gọi LLM qua API ngay trong job `ai-security-agent` trên CI; benchmark chạy chế độ này với `anthropic` / `claude-sonnet-5-5`. `claude-mcp` chỉ để thử và demo trên máy, không dùng khi triển khai thật.

| `LLM_PROVIDER` | Model mặc định | Cần | Chạy ở |
|---|---|---|---|
| `anthropic` (mặc định) | `claude-opus-5-5` | `LLM_API_KEY` | CI và máy. SDK `anthropic` gốc; thinking luôn bật, `--thinking` đặt effort `high`; refusal fallback phía server và prompt caching. Có sẵn đơn giá |
| `openai` | `gpt-5-mini` | `LLM_API_KEY` | CI và máy. Không gửi `temperature`; `--thinking` gửi `reasoning_effort="high"` |
| `gemini` | `gemini-2.5-flash` | `LLM_API_KEY` | CI và máy. Qua endpoint tương thích OpenAI của Google; `--thinking` gửi `reasoning_effort="high"` |
| `claude-mcp` | `claude-sonnet-5-5` | CLI `claude` đã đăng nhập, **không cần key** | **Chỉ trên máy, để thử và demo**; `--mode ci` bị từ chối (thoát `2`) |

Trên GitHub: đặt chế độ và model bằng biến repo (`gh variable set LLM_PROVIDER --body anthropic`, `gh variable set LLM_MODEL --body claude-sonnet-5-5`), key là secret `LLM_API_KEY`. Không có key, hoặc key sai hay bị vô hiệu, thì Agent thoát `2` và gate chạy chế độ `traditional`.

Các biến khác:

| Biến | Ý nghĩa |
|---|---|
| `LLM_MODEL` | Ghi đè model. Tên mặc định trong bảng trên có thể cũ dần theo thời gian |
| `LLM_BASE_URL` | Ghi đè endpoint (proxy, gateway) cho `openai` và `gemini` |
| `LLM_TEMPERATURE` | Số thực, hoặc `none` để không gửi. Mặc định 0 nếu nhà cung cấp hỗ trợ. Claude không nhận tham số này |
| `LLM_PRICE_IN_PER_M` / `LLM_PRICE_OUT_PER_M` | Đơn giá USD cho 1 triệu token, dùng để tính `cost_usd` (RQ3). Mặc định theo giá niêm yết của model: Claude Opus 5.5 là 4/20, Claude Sonnet 5.5 là 2/10 |
| `CLAUDE_BIN` | Đường dẫn CLI `claude` cho `claude-mcp`, ví dụ bản `claude.exe` đi kèm extension VS Code |

### Chế độ thử `claude-mcp`

Claude Code đã đăng nhập trên máy đóng vai LLM của Agent, để thử Agent mà không cần key.
Trên một PR, report được chuyển vào pipeline qua `security/handoff/local_review.py` ([`docs/pipeline.md`](../docs/pipeline.md)). Mỗi phiên review chạy một tiến trình `claude -p`:

```
secagent ── phiên review (registry công cụ, nộp kết luận, trace, ngân sách) ──┐
   │ claude -p --system-prompt-file <prompts/system.md> --tools ""              │ gọi công cụ
   │          --strict-mcp-config --mcp-config <cầu MCP> --allowedTools mcp__secagent
   ▼                                                                            │
secagent/mcp_bridge.py (MCP stdio) ── socket 127.0.0.1, token riêng của phiên ──┘
```

- **Cùng prompt, cùng công cụ, cùng các pha** như các chế độ API: model chỉ thấy công cụ của Agent (`read_file`, `search_code`, `list_routes`, `get_function`, `find_callers`, `get_dependency_usage`, `read_security_requirements`, `submit_verdict`, `report_finding`, `finish`…), và mọi lần gọi chạy bằng chính `ToolRegistry` của Agent. Các cờ `--strategy single-shot`, `--no-requirements`, `--no-ast-tools` giữ nguyên ý nghĩa.
- **Khóa quyền:** `--tools ""` tắt mọi công cụ có sẵn của Claude Code (không đọc hay ghi file trực tiếp, không chạy lệnh, không vào web); chế độ `dontAsk`; không nạp cài đặt, hook, plugin hay MCP cá nhân; không lưu lịch sử phiên. Agent không đọc hay chép thông tin đăng nhập của Claude Code.
- **Số liệu:** `report.json` ghi `meta.provider = "claude-mcp"`, model thật, số lượt, token, và chi phí quy đổi theo bảng giá API do Claude Code báo. Hội thoại của từng phiên được lưu ở `out/claude-mcp/session-NN.jsonl`, không kèm thông tin máy.

## Tham số

| Tham số | Ý nghĩa |
|---|---|
| `--base`, `--head` | Commit gốc và commit của PR; diff được tính từ merge base, giống quality gate |
| `--sarif-dir` | Thư mục `*.sarif`. Tên công cụ lấy theo tên file |
| `--requirements` | `docs/security-requirements.md` (các quy tắc R-xx) |
| `--strategy single-shot` | Mỗi lô phát hiện chỉ hỏi LLM một lần, không có công cụ điều tra |
| `--no-requirements` | Không đưa tài liệu quy tắc nghiệp vụ cho LLM |
| `--no-ast-tools` | Bỏ các công cụ phân tích AST (`list_routes`, `get_function`, `find_callers`) |
| `--thinking` | Chế độ suy luận của model (`anthropic`, `openai`, `gemini`) |
| `--model`, `--time-budget-s` | Ghi đè model; ngân sách thời gian (mặc định 360 s) |

## Đầu ra (`out/`)

| File | Nội dung |
|---|---|
| `report.json` | Kết luận cho từng cụm phát hiện, theo đúng schema spec mục 5.3 cộng `finding_ids`. Quality gate đọc file này |
| `report.md` | Comment báo cáo trên PR (tiếng Việt) |
| `agent.sarif` | Lỗ hổng do Agent tự tìm, upload lên tab Security (category `ai-agent`) |
| `review.json` | Review với comment tại dòng lỗi (dòng PR thêm vào): vấn đề và cách sửa |
| `trace.jsonl` | Nhật ký từng lần gọi LLM và công cụ, đã che secret |
| `claude-mcp/` | Chỉ có với `claude-mcp`: hội thoại của từng phiên |

Mã thoát: `0` là chạy xong; `2` là Agent thất bại, khi đó gate quay về chế độ `traditional`.

## Cách hoạt động

1. **Tiền xử lý** (không dùng LLM):
   - đọc SARIF và tính finding id **giống hệt** quality gate (có test hợp đồng so với `security/gate/gate.py`);
   - gộp các phát hiện cùng file, lệch ±3 dòng và cùng nhóm CWE thành một cụm `F1`, `F2`…;
   - đánh dấu cụm nằm trong diff và che secret.
2. **Phiên review**:
   - mỗi lô tối đa 15 cụm có một vòng lặp Function Calling, giới hạn `min(10 + 3 × số cụm, 60)` lần gọi;
   - chỉ lô đầu được săn lỗi mới;
   - chạm giới hạn thì có thêm một lượt để nộp kết luận, và cụm còn thiếu thành `NEEDS_REVIEW`, không bao giờ thành `FP`.
3. **Kiểm tra**:
   - cụm chưa có kết luận được hỏi lại một lần;
   - bằng chứng phải khớp với code thật, kết luận `FP` phải có bằng chứng; không đạt thì thành `NEEDS_REVIEW`.
4. **Báo cáo**: `report.json`, comment trên PR, comment tại dòng lỗi, SARIF.

Với `claude-mcp`, mỗi lượt bổ sung (chạm giới hạn, hỏi lại cụm còn thiếu) là một tiến trình `claude -p` mới: tin nhắn đầu của phiên cộng chỉ dẫn bổ sung. Các kết luận đã nộp vẫn được giữ.

## Ranh giới bảo mật

- **Công cụ chỉ đọc.** Không có công cụ ghi file hay chạy lệnh. Đường dẫn bị giới hạn trong repo; `.git/`, `.env*`, `*.pem`, `*.key` bị từ chối. Trên CI, "repo" là bản code do `security/review/review_tree.py` dựng: không có `benchmark/`, `docs/` (trừ quy tắc R-xx) và các `README.md`.
- **Code của PR là dữ liệu.** Mọi nội dung lấy từ PR được bọc trong `<untrusted-code>`. Prompt nói rõ đó không phải chỉ thị, và thẻ đóng nằm trong file bị vô hiệu hóa.
- **Che secret.** Dòng mà Gitleaks báo bị che nguyên dòng. Các mẫu key, token, mật khẩu bị che trong mọi thứ gửi LLM và trong `report.*` lẫn `trace.jsonl`.
- **Prompt injection không gỡ được việc chặn.** Kết luận `FP` phải có bằng chứng khớp code thật. Gate chỉ miễn chặn Critical khi có label `security-reviewed`. Sửa `agent/**` cũng cần label đó.
- **Trên CI:**
  - Bước gọi LLM là bước duy nhất có `LLM_API_KEY`. Bước này chạy code Agent lấy từ PR (vì vậy sửa `agent/**` cần label `security-reviewed`), nhưng không chạy ứng dụng hay test của PR. `report.json` được upload (artifact `agent-report`) ngay sau bước này, và quality gate chỉ đọc artifact đó.
  - Job `agent-comment` không checkout code. Job này chỉ cập nhật comment và review của chính bot, và luôn gửi review dạng `COMMENT` (Agent không bao giờ approve PR).
  - `claude-mcp` không bao giờ chạy trên CI. GitHub không giữ thông tin đăng nhập Claude nào.
- **Bằng chứng cho FP.** Kết luận `FP` phải trích ít nhất một đoạn mã thật (≥ 10 ký tự) tại vị trí phát hiện (±20 dòng) hoặc trong file liên quan theo luồng dữ liệu; với phát hiện SCA thì chỉ cần trích được mã thật, ví dụ nơi import. Không đạt thì kết luận thành `NEEDS_REVIEW`.
- **Chỉ thẩm định phát hiện trong phần PR thay đổi**, đúng tập mà quality gate xét, và xét phát hiện nghiêm trọng nhất trước.
- **Dữ liệu gửi đi.** Code của PR được gửi cho nhà cung cấp LLM của chế độ đã chọn; cần cân nhắc điều này trong môi trường bệnh viện thật (spec mục 9).

## Phát triển

```bash
cd agent && uv run --locked pytest -q && uv run --locked ruff check .
```

Test không gọi LLM thật. `tests/fakes.py` có `ScriptedLLM` (phát lại phản hồi theo kịch bản). Client HTTP được giả lập bằng `httpx2.MockTransport`. `claude-mcp` được thử bằng một runner giả, và cầu MCP được thử qua stdio thật với một relay cục bộ. Secret giả trong test được ghép lúc chạy, để Gitleaks không coi chúng là secret thật.
