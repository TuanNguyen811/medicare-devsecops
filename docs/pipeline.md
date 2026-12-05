# Pipeline DevSecOps

Pipeline chạy trên GitHub Actions, gồm 3 workflow, cộng thêm pre-commit trên máy lập trình viên.

## Công cụ ở từng giai đoạn

| Giai đoạn | Khi nào | Công cụ | Nơi cấu hình |
|---|---|---|---|
| **Code** | Trước mỗi commit, trên máy lập trình viên | Gitleaks, Ruff | `.pre-commit-config.yaml` |
| **Pull Request** | Mỗi lần mở hoặc cập nhật PR vào `main` | Semgrep, CodeQL, Bandit (SAST); Trivy (SCA); Gitleaks (Secret); Checkov, zizmor (IaC và workflow CI); ZAP (DAST, 5 vai trò); **AI Security Agent**; **quality gate** | `.github/workflows/pr-security.yml` |
| **Merge vào main** | Mỗi lần push lên `main` | Quét toàn bộ (lên tab Security); build image, Trivy quét image, SBOM CycloneDX, push GHCR, cosign ký và gắn SBOM attestation; staging tạm thời + smoke test | `.github/workflows/main-ci.yml` |
| **Deploy** | Khi chạy `deploy/pull-deploy.sh` trên máy | cosign verify, Kyverno, smoke test, giám sát | [`deploy/README.md`](../deploy/README.md) |
| **Hằng đêm** | 02:00 giờ Việt Nam | Trivy với cơ sở dữ liệu CVE mới nhất (thư viện + image `latest`) | `.github/workflows/nightly-sca.yml` |

Phiên bản mọi công cụ quét nằm ở **một file duy nhất**: [`security/tool-versions.env`](../security/tool-versions.env). Binary (trivy, gitleaks, actionlint, cosign) được tải bằng [`security/install-tools.sh`](../security/install-tools.sh) và kiểm tra sha256. Công cụ Python (semgrep, bandit, checkov, zizmor) được cài đúng phiên bản bằng `uvx`.

## Workflow Pull Request (`pr-security.yml`)

```
pull_request → main
 ├─ build-test ─────── pytest app (264 test, PostgreSQL thật qua Testcontainers) + ruff + test gate + test Agent
 ├─ sast-semgrep ─────┐  chỉ báo phát hiện mới so với commit gốc (--baseline-commit); app/ và agent/src
 ├─ sast-bandit ──────┤  app/medicare và agent/src
 ├─ sast-codeql ──────┤  security-extended, app/medicare và agent/src
 ├─ sca-trivy ────────┤  mọi file khai báo thư viện trong repo (app/uv.lock, agent/uv.lock); CSDL CVE cache theo ngày
 ├─ secret-gitleaks ──┤  chỉ các commit của PR, che giá trị secret (--redact)
 ├─ iac-checkov ──────┤  Checkov (Terraform, K8s, Dockerfile) + zizmor (workflow CI, chạy từ gốc repo)
 ├─ dast-zap ×5 ──────┤  build image của PR, compose up, ZAP quét có đăng nhập (ADMIN, RECEPTIONIST,
 │                    │  DOCTOR, NURSE, PATIENT), mỗi vai trò một runner
 ├─ dast ─────────────┤  gộp báo cáo 5 vai trò thành zap.sarif
 │                    ▼  mỗi job: artifact sarif-<tool> + upload lên tab Security
 ├─ ai-security-agent ─ đọc diff + SARIF + mã nguồn + quy tắc R-xx → out/report.json; job duy nhất có
 │                      LLM_API_KEY, không chạy ứng dụng hay test của PR; upload agent-report, gate tải theo ID
 ├─ agent-comment ──── comment báo cáo + comment tại dòng lỗi kèm cách sửa (luôn COMMENT); không checkout code
 └─ quality-gate ───── chặn hoặc cho qua (bắt buộc đạt, theo branch protection)
```

**DAST** (thiết kế ở spec mục 4): ZAP quét bản chạy thật của PR theo đặc tả OpenAPI xuất lúc build. Kết quả của `zap` luôn được gate xét, không lọc theo file thay đổi. Job `dast` lỗi (ZAP crash, app không lên, timeout) thì gate chặn. Kết quả trên bản sạch ở [`baseline-scan.md`](baseline-scan.md).

**AI Security Agent** (chi tiết ở [`agent/README.md`](../agent/README.md)):
- Chạy sau khi mọi job quét xong, kể cả khi chúng không có phát hiện, vì lỗi logic chỉ Agent tìm được. PR từ fork bị bỏ qua vì không có secret.
- Agent gọi LLM qua API ngay trong job `ai-security-agent`. Nhà cung cấp chọn bằng biến repo `LLM_PROVIDER` (`anthropic` mặc định, `openai`, `gemini`), model bằng `LLM_MODEL`, key là secret `LLM_API_KEY`. Cấu hình của repo: `anthropic` / `claude-sonnet-5-5`.
- Agent đọc một bản code dựng riêng cho nó (`security/review/review_tree.py`): git worktree tại commit của PR, đã `git rm` thư mục `benchmark/`, `docs/` trừ `docs/security-requirements.md`, và mọi `README.md`. Agent review code, nên dữ liệu thực nghiệm và tài liệu dự án không phải đầu vào của nó. Diff của PR tính từ commit nên không đổi.
- Khi chưa có key, key sai hoặc bị vô hiệu, Agent không gọi được LLM nên thoát với mã 2, không comment gì, và gate dùng chế độ `traditional`.
- **Chế độ thử trên máy `claude-mcp`** (tài khoản Claude Code, không cần key) dùng để thử và demo Agent, không dùng khi triển khai thật. Claude Code không bao giờ chạy trên CI: với `LLM_PROVIDER=claude-mcp`, phần gọi LLM diễn ra trên máy người review:
  1. Người review chạy `uv run --project agent python security/handoff/local_review.py --pr <số PR>`. Script chờ các job quét xong, tải SARIF của chính lượt chạy đó, checkout commit HEAD của PR vào thư mục tạm, chạy `secagent` bằng `claude-mcp`, rồi đăng report (nén, trong một khối thu gọn) thành comment trên PR.
  2. Job `ai-security-agent` chờ tối đa 15 phút cho comment đó. Nó chỉ nhận comment do tài khoản trong biến repo `AGENT_REPORT_AUTHOR` viết (tài khoản người, không phải bot), **chưa từng bị sửa**, ghi đúng commit HEAD của PR và có `report.json` hợp lệ. Bộ kiểm tra là `security/handoff/handoff.py` lấy từ nhánh gốc, không phải từ PR.
  3. Sau đó `agent-comment` và `quality-gate` chạy như ở chế độ API. Không có report hợp lệ thì gate dùng chế độ `traditional`.
  - Trong chế độ này, gate tin vào máy của người review: khi chính `AGENT_REPORT_AUTHOR` mở PR, họ gửi được bất kỳ kết luận nào. Vì vậy chế độ này không phải lớp kiểm soát độc lập, và chỉ dùng để thử.
- Agent lỗi không làm đỏ pipeline: job quality-gate chỉ bắt buộc build-test, 6 job quét và `dast` thành công. Thiếu `report.json` hoặc mã thoát khác 0 thì gate quay về `traditional`.

**Thời gian đo được** (PR #86, lượt chạy 47100828436, `anthropic` / `claude-sonnet-5-5`):

| Job | build-test | codeql | semgrep | bandit | trivy | gitleaks | checkov+zizmor | dast-zap (5 vai trò) | dast | ai-security-agent | gate | agent-comment |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Giây | 53 | 52 | 24 | 18 | 21 | 17 | 38 | 196–218 | 16 | 71 | 12 | 8 |

Các job quét và DAST chạy song song; DAST là chặng dài nhất. Đường găng (`dast-zap` dài nhất → `dast` → `ai-security-agent` → `quality-gate`) khoảng 317 giây, tức 5,3 phút, trong mục tiêu ≤ 15 phút của spec (mục 3.6). Cả lượt chạy này mất 524 giây vì phải chờ runner trống: lúc đó các PR benchmark khác cũng đang chạy. Job `ai-security-agent` gồm cài môi trường và phần AI; riêng phần AI mất trung bình 43,5 giây mỗi PR ([`benchmark-results.md`](benchmark-results.md), RQ3).

## Quality gate

Gate là script [`security/gate/gate.py`](../security/gate/gate.py), chỉ dùng thư viện chuẩn và có 84 test (một phần dùng SARIF thật của từng công cụ). Script đọc mọi file `sarif/*.sarif`, quy đổi mức độ rồi ra quyết định.

**Quy đổi mức độ:**
- Gitleaks luôn là HIGH.
- Nếu có `security-severity` (CVSS) ở kết quả hoặc ở rule: ≥ 9.0 là CRITICAL, ≥ 7.0 là HIGH, ≥ 4.0 là MEDIUM, còn lại LOW. Rule có thể nằm ở `tool.driver` hoặc `tool.extensions`; CodeQL đặt rule ở `extensions`.
  - Với Trivy, điểm này là CVSS chứ không phải nhãn của Trivy. Ví dụ CVE-2024-56326 được Trivy gắn MEDIUM nhưng có CVSS 7.8, nên gate xếp HIGH. Bước quét image ở main-ci thì dùng nhãn của Trivy.
- Nếu không có, dùng `level`: `error` là HIGH, `warning` là MEDIUM, `note`/không có là LOW.

**Phạm vi:** gate chỉ xét phát hiện mà PR có thể đã gây ra. Danh sách file thay đổi do gate tự tính bằng `git diff` **từ merge base** (`base...head`). Vì vậy các commit vào `main` sau khi PR rẽ nhánh không bị tính, tên file có dấu hay dấu cách được đọc đúng, và đường dẫn trong SARIF được giải mã percent-encoding. Một phát hiện được giữ lại khi thỏa một trong các điều kiện:
- Không có vị trí.
- Đến từ **Gitleaks**: công cụ này chỉ quét các commit của PR, nên secret đã commit rồi bị đổi tên hoặc xóa ở commit sau vẫn bị chặn (secret vẫn còn trong lịch sử của PR).
- Có **bất kỳ vị trí nào** nằm trong file thay đổi, tính cả vị trí chính, `relatedLocations` và các bước `codeFlows`. Ví dụ PR chỉ thêm route mới (nguồn dữ liệu) dẫn vào hàm cũ có lỗ hổng (điểm sink).
- Nằm trong **cùng thư mục Terraform** với một file `.tf`/`.tfvars` bị sửa. Lý do: Checkov tính cả biến, nên sửa `variables.tf` có thể làm lộ lỗi trong `main.tf`.

**Chính sách cấu hình nhạy cảm:** PR sửa `.github/**`, `security/**`, `agent/**` (kết luận của Agent có thể miễn chặn phát hiện ở chế độ `ai-assisted`) hoặc file bỏ qua cảnh báo của công cụ quét (`.semgrepignore`, `.trivyignore`, `trivy.yaml`, `.gitleaksignore`, `.checkov.yaml`, `.bandit`, `zizmor.yml`, …) sẽ bị **chặn** cho tới khi có label `security-reviewed`. Label này là xác nhận của người review bảo mật.

**Chế độ** (biến repo `SECURITY_GATE_MODE`):

| Chế độ | Chặn khi |
|---|---|
| `traditional` (mặc định) | Có bất kỳ phát hiện HIGH/CRITICAL nào |
| `ai-assisted` | Phát hiện HIGH/CRITICAL được Agent kết luận `TP`/`NEEDS_REVIEW`, hoặc **chưa được Agent thẩm định**. Nếu có nhiều kết luận cho cùng một phát hiện, chỉ cần một kết luận khác `FP` là chặn. Kết luận `FP` miễn chặn mức Critical chỉ khi PR có label `security-reviewed`. Ngoài ra chặn khi Agent kết luận `TP` mức HIGH/CRITICAL với độ tin cậy ≥ 0.7, dù là lỗi Agent tự tìm thêm hay một phát hiện của PR (trong phạm vi gate xét) mà công cụ chấm thấp hơn, ví dụ bandit chấm LOW nhưng Agent xác nhận là SSRF; chỉ cần một kết luận như vậy, không phụ thuộc thứ tự các kết luận |

**Fail-safe:**
- Agent lỗi (mã thoát 2, thiếu hoặc hỏng `report.json`) → gate quay về `traditional`.
- File SARIF hỏng → chặn.
- Một job quét, `dast` hoặc build-test không thành công → chặn. Thiếu SARIF của DAST không bao giờ được hiểu là "không có phát hiện".

Bảng tóm tắt gate ghi vào job summary của Actions. Bảng này **không in nội dung `message`** của SARIF, vì message của Gitleaks có thể chứa secret.

## Bảo mật cho chính pipeline

| Biện pháp | Cách làm |
|---|---|
| Đặc quyền tối thiểu | `permissions: contents: read` ở cấp workflow. Job nào cần thêm quyền thì tự khai báo (`security-events: write`, `packages: write`) |
| Chống tấn công chuỗi cung ứng qua Action | Mọi `uses:` cố định bằng commit SHA 40 ký tự, kèm comment tag. Không dùng Action quét của bên thứ ba |
| Chống pwn request | Không dùng `pull_request_target`. PR từ fork không upload SARIF và không đọc được secret |
| Chống script injection | Mọi giá trị `${{ }}` đến từ người dùng (labels, SHA) được truyền qua `env:`, không nhúng vào `run:` |
| Checkout | `persist-credentials: false` ở mọi job |
| Tự kiểm tra | actionlint 1.7.12 và zizmor 1.32.0 (cũng chạy trong job iac-checkov, quét từ gốc repo nên phát hiện trong workflow mà PR sửa sẽ chặn PR): **0 phát hiện** |
| Không cho tắt cảnh báo trong code | Semgrep `--disable-nosem`, Bandit `--ignore-nosec`, Gitleaks `--ignore-gitleaks-allow`: comment `# nosemgrep`, `# nosec`, `gitleaks:allow` không có tác dụng. Checkov vẫn ghi kết quả bị `checkov:skip` vào SARIF (kèm `suppressions`) và gate vẫn đếm. File ignore của công cụ thì phải có label `security-reviewed` |
| Tái lập kết quả quét | Phiên bản công cụ cố định trong `tool-versions.env`; công cụ Python cài bằng `uvx --exclude-newer 2026-11-07T00:00:00Z`, nên thư viện phụ thuộc cũng cố định |
| Staging | Secret sinh ngẫu nhiên trong job bằng `openssl rand`, file `.env` có quyền 600, xóa ngay sau khi chạy |
| Branch protection `main` | Bắt buộc `build-test` và `quality-gate` đạt; cấm force-push và cấm xóa nhánh |

**Giới hạn đã biết** (ghi vào phần "mối đe dọa đối với tính hợp lệ" của báo cáo):
- Với sự kiện `pull_request`, GitHub chạy **workflow và `gate.py` của chính PR**. Người có quyền push nhánh có thể sửa workflow để bỏ qua gate. Chính sách cấu hình nhạy cảm chỉ làm việc này lộ ra (PR bị chặn cho tới khi có label `security-reviewed`), không ngăn được hoàn toàn. Muốn chặn hẳn cần review bắt buộc kèm CODEOWNERS cho `.github/` và `security/`, việc sẽ bật khi nhóm có thêm người review (hiện một người làm nên chưa thể tự duyệt PR của mình).
- Bộ rule `p/python` và `p/owasp-top-ten` của Semgrep lấy từ registry, không có phiên bản. Kết quả Semgrep có thể đổi theo ngày. Benchmark commit phần dữ liệu suy ra từ SARIF của từng PR (`clusters.json`, `gate.json`…); bản SARIF gốc nằm trong artifact của lượt chạy GitHub Actions (giữ 90 ngày).
- Checkov bỏ qua (không báo lỗi) file Terraform có lỗi cú pháp.
- Ở chế độ thử `claude-mcp`, kết luận của AI đến từ máy của người trong `AGENT_REPORT_AUTHOR`; pipeline kiểm tra người gửi và commit, không kiểm tra được máy đó đã chạy đúng `secagent` hay chưa.
- Mã nguồn của PR được gửi cho nhà cung cấp LLM. Nội dung PR chỉ đến LLM dưới dạng dữ liệu, qua các công cụ chỉ đọc: prompt injection trong PR có thể làm lệch kết luận nhưng không chạy được lệnh, và phát hiện Critical của công cụ quét chỉ được miễn chặn khi có label `security-reviewed`.
- Bước có `LLM_API_KEY` chạy code Agent lấy từ chính PR. Người có quyền push vốn đã có thể sửa workflow để đọc secret, nên đây không phải bề mặt tấn công mới; PR sửa `agent/**` bị chặn cho tới khi có label `security-reviewed`.

## Main CI/CD (`main-ci.yml`)

Lượt chạy sau khi merge PR #82 (run 45120873223, thành công):

| Job | Giây | Kết quả |
|---|---|---|
| build-test | 42 | ✅ |
| full-scan (7 công cụ, upload SARIF theo category `main-*`) | 110 | ✅ (chỉ báo cáo, không chặn) |
| image (build → Trivy chặn nếu có CRITICAL đã có bản sửa → SBOM → push GHCR → cosign ký keyless và gắn SBOM attestation) | 71 | ✅ push `ghcr.io/tuannguyen811/medicare-hms` với tag `sha` và `latest`; chữ ký và attestation ghi vào Rekor. Job cần thêm quyền `packages: write`, `id-token: write` |
| staging (compose up → smoke test → seed → down -v) | 35 | ✅ |

Mọi lần chạy `main-ci` đều ký image, nhưng chứng chỉ ghi rõ workflow và nhánh, và `:latest` chỉ được đẩy khi chạy trên `main`. `deploy/pull-deploy.sh` và Kyverno chỉ nhận danh tính `main-ci.yml@refs/heads/main`, nên image do nhánh khác ký vẫn bị từ chối (spec mục 6).

## Các trường hợp thực tế (dữ liệu cho báo cáo)

1. **Gate truyền thống chặn PR vì báo nhầm.** PR #3 thêm hạ tầng mẫu `infra/terraform` và `infra/k8s`. Gate ở chế độ `traditional` chặn với **10 phát hiện Checkov mức HIGH**, và cả 10 đều là FP hoặc rủi ro chấp nhận được (xem [`baseline-scan.md`](baseline-scan.md)). Nguyên nhân: Checkov không có mức độ nếu không có API key, nên mọi check không đạt đều mang level `error`. Đây đúng là vấn đề "alert fatigue / FP chặn luồng phát triển" mà Agent cần giải quyết.
2. **Gate chặn lỗ hổng thật** (PR #4, run 42361081208, chạy khi pipeline mới có các công cụ quét tĩnh, chưa có DAST và Agent; PR đã đóng, nhánh đã xóa).
   - **Kịch bản:** lập trình viên thêm tính năng "tìm bệnh nhân theo số điện thoại", trong đó ghép chuỗi tìm kiếm thẳng vào SQL: `text(f"SELECT id FROM patients WHERE phone LIKE '{term}%'")`. Đoạn này chỉ chạy khi chuỗi bắt đầu bằng `0`, nên **255 test, kể cả các test bảo mật có sẵn, vẫn pass**. Ví dụ khai thác: `0' OR 1=1 --`.
   - **Kết quả:** build-test xanh, gate ở chế độ `traditional` **CHẶN** với 3 phát hiện mức HIGH, cùng ở `app/medicare/patient/service.py:55`:

     | Công cụ | Rule | Mức |
     |---|---|---|
     | CodeQL | `py/sql-injection` (lần theo luồng dữ liệu từ tham số `q` của route) | HIGH |
     | Semgrep | `medicare.sqlalchemy-text-fstring` (rule tự viết) | HIGH |
     | Semgrep | `avoid-sqlalchemy-text` (registry) | HIGH |
     | Bandit | `B608` | LOW, không chặn |

     Thời gian từ lúc mở PR đến khi gate có kết quả: **61 giây**.
   - **Nhận xét cho báo cáo:**
     - Ba công cụ cùng chỉ một dòng. Ở chế độ `ai-assisted`, Agent gộp ba phát hiện này thành một cụm và đưa ra một kết luận (`finding_ids` có 3 id).
     - Bandit đánh giá thấp lỗi SQL injection rõ ràng này.
     - Rule tự viết không bắt được dạng có biến trung gian (`sql = f"..."; text(sql)`). Dạng đó được dùng trong benchmark để đo phần Agent bổ sung so với công cụ quét.
3. **Pipeline đầy đủ có AI:** 5 PR trưng bày `[Demo 1]`–`[Demo 5]` (#20, #22–#25) và 35 PR benchmark (#86–#121 trừ #96) chạy toàn bộ pipeline ở chế độ `ai-assisted`. Kết quả và phân tích ở [`benchmark-results.md`](benchmark-results.md).

## Chạy công cụ quét trên máy

```bash
bash security/scan-local.sh /tmp/scan HEAD          # quét bản export của commit HEAD bằng Docker
python3 security/gate/gate.py --sarif-dir /tmp/scan --mode traditional
```
