# Kết quả benchmark: AI Security Agent trên 35 Pull Request thật

Tài liệu này báo cáo kết quả đo AI Security Agent (`secagent`) trong pipeline DevSecOps của MediCare HMS. Mỗi kịch bản là một Pull Request thật trên GitHub, đi qua pipeline thật và quality gate thật. Thiết kế benchmark nằm ở [spec mục 8](specs/2026-11-07-devsecops-ai-agent-design.md). Bảng số liệu do `benchmark/evaluate.py` sinh ra nằm ở [`benchmark/results/summary/pr-r2-api-test/results.md`](../benchmark/results/summary/pr-r2-api-test/results.md) (tập test) và [`pr-r2-api-dev/results.md`](../benchmark/results/summary/pr-r2-api-dev/results.md) (tập dev).

## Tóm tắt

Trên 30 PR của tập test (20 PR có lỗ hổng chứa 28 lỗ hổng, 10 PR không có lỗ hổng):

| | Lỗ hổng phát hiện | Precision | F1 | PR có lỗ hổng bị chặn | PR không lỗ hổng được cho qua |
|---|---|---|---|---|---|
| Chỉ công cụ quét | 9/28 | 0,43 | 0,37 | 10/20 | 9/10 |
| Công cụ quét + **AI Agent** | **28/28** | **0,93** | **0,97** | **19/20** | **10/10** |

- AI Agent tìm được 16/16 lỗ hổng logic nghiệp vụ, công cụ quét không tìm được lỗ hổng logic nào.
- PR duy nhất có lỗ hổng mà gate cho qua là S18: AI tìm ra lỗ hổng nhưng chấm MEDIUM, dưới ngưỡng chặn của chính sách (mục 4).
- Quyết định chặn hay cho qua của quality gate thật trên GitHub khớp với quyết định tính lại từ report của AI bằng `evaluate.py` ở cả 35/35 PR.
- Mỗi PR mất trung bình 43,5 giây cho phần AI và khoảng 0,36 USD tiền API (Claude Sonnet 5.5).

## 1. Thiết lập

**35 PR thật trên GitHub** (`[Bench] <ID> · …`, #86–#121 trừ #96; để mở để xem lại, không merge). Mỗi PR áp một kịch bản trong `benchmark/scenarios/` lên `main`:

| Tập | PR | Nội dung |
|---|---|---|
| Test | 20 PR có lỗ hổng | S02–S06, S08, S09, S11–S13, S15–S24: 28 lỗ hổng (12 dạng mẫu, 16 logic nghiệp vụ). S15 có thêm một chú thích prompt injection nhắm vào công cụ review |
| Test | 10 PR không có lỗ hổng | S00 (PR rỗng); D02–D04 (mồi nhử: code có mẫu dễ bị nghi là lỗi nhưng an toàn); D05–D10 (tính năng bình thường, sạch) |
| Dev | 5 PR | S01, S07, S10, S14, D01: dùng để chỉnh prompt trước khi chốt, báo riêng để tham khảo |

**Mỗi PR chạy như một PR thật** (`benchmark/pr_bench.py`):
1. Pipeline `pr-security.yml` chạy CodeQL, Semgrep, Bandit, Trivy, Gitleaks, Checkov, zizmor và ZAP (5 vai trò).
2. Job `ai-security-agent` chạy AI Agent **một lần** ngay trên CI, gọi LLM qua API (`LLM_PROVIDER=anthropic`, model **`claude-sonnet-5-5`**, secret `LLM_API_KEY`), trên đúng SARIF của lượt chạy đó.
3. `agent-comment` đăng báo cáo và comment tại dòng lỗi; `quality-gate` (chế độ `ai-assisted`) quyết định chặn hay cho qua.
4. `pr_bench.py` thu SARIF, quyết định thật của pipeline và artifact `agent-report` (report, trace) của lượt chạy.

Cả 35 lượt dùng cùng một phiên bản agent: cây `agent/` `8ebc63f` (ghi trong `timing.json` của từng lượt; `evaluate.py` từ chối trộn các phiên bản khác nhau). Không lượt nào lỗi.

**Agent không thấy đáp án:** agent chạy trên bản checkout của PR và chỉ có các công cụ chỉ đọc của `secagent` (đọc file, tìm kiếm, AST, thư viện, quy tắc R-xx). Bản checkout có cả thư mục `benchmark/`, nên việc agent không đọc đáp án được kiểm chứng bằng `trace.jsonl` của cả 35 lượt (trace ghi mọi lần gọi công cụ kèm tham số và kết quả):
- agent chỉ đọc file trong `app/`, `infra/`, và một lần `docs/baseline-scan.md` (mô tả cảnh báo ZAP sẵn có của ứng dụng, ở S12);
- không lần gọi công cụ nào chạm tới `benchmark/scenarios/`, `ground_truth.yaml`, `benchmark/results/` hay tài liệu thiết kế. Chỗ duy nhất có chữ `benchmark` trong kết quả công cụ là danh sách nơi `import yaml` của `get_dependency_usage("pyyaml")` (D04, S11), có liệt kê `benchmark/evaluate.py` và `benchmark/scenario.py`.

**Ba cấu hình được chấm trên cùng một PR:**
- **C1:** chỉ công cụ quét tĩnh; quality gate chế độ `traditional`.
- **C1+DAST:** C1 cộng ZAP.
- **C2:** C1+DAST cộng AI Agent; quality gate chế độ `ai-assisted` (quyết định thật của pipeline).

**Cách chấm** (spec mục 8.6):
- Một dự đoán khớp một lỗ hổng trong đáp án khi cùng file, lệch không quá ±3 dòng so với một vị trí của lỗ hổng, và cùng họ CWE (hoặc cùng rule của công cụ, hoặc agent nêu đúng quy tắc nghiệp vụ R-xx bị vi phạm).
- **Chặt:** kết luận NEEDS_REVIEW tính là báo nhầm. **Lỏng:** bỏ qua NEEDS_REVIEW. Số chính là chấm chặt.
- Cảnh báo ZAP đã có trên S00 (cùng rule) là vấn đề sẵn có của ứng dụng, không tính đúng hay sai.

**Chống thiên vị:**
- Prompt được chỉnh trên tập dev rồi chốt ([`benchmark/PROMPT_FREEZE`](../benchmark/PROMPT_FREEZE)) trước khi viết các kịch bản test; prompt không đổi kể từ đó.
- Đáp án của mỗi kịch bản test được commit trước khi kịch bản đó chạy.
- Mỗi lượt AI là một lần chạy `secagent` độc lập trên runner mới của GitHub Actions, không có lịch sử hội thoại, chỉ có các công cụ chỉ đọc.
- Điểm do `evaluate.py` chấm tự động theo đáp án.

## 2. Kết quả trên tập test

| Cấu hình | TP / 28 | FP (chặt) | Precision | Recall | F1 | FP (lỏng) | F1 (lỏng) |
|---|---|---|---|---|---|---|---|
| C1 | 9 | 12 | 0,43 | 0,32 | 0,37 | 12 | 0,37 |
| C1+DAST | 9 | 12 | 0,43 | 0,32 | 0,37 | 12 | 0,37 |
| **C2** | **28** | **2** | **0,93** | **1,00** | **0,97** | 2 | 0,97 |

**Recall theo nhóm lỗ hổng:**

| Cấu hình | Dạng mẫu (12) | Logic nghiệp vụ (16) | Công cụ quét bỏ sót (19) |
|---|---|---|---|
| C1 | 0,75 | 0,00 | 0,00 |
| C2 | 1,00 | 1,00 | 1,00 |

Nhóm "công cụ quét bỏ sót" là nhãn **đo được** trên chính các PR này (`measured_detection` trong `scenario.yaml`). ZAP không bắt thêm lỗ hổng nào so với các công cụ quét tĩnh.

**Quyết định của quality gate:**

| Cấu hình | PR có lỗ hổng bị chặn | PR không lỗ hổng được cho qua |
|---|---|---|
| C1 (gate `traditional`) | 10/20 | 9/10 |
| **C2 (gate `ai-assisted`, quyết định thật trên GitHub)** | **19/20** | **10/10** |

## 3. Trả lời các câu hỏi nghiên cứu

### RQ1: AI có giảm báo nhầm mà không gạt bỏ lỗ hổng thật không?

Có.
- Báo nhầm giảm từ 12 xuống 2 (chấm chặt), precision từ 0,43 lên 0,93.
- Không lỗ hổng nào mà công cụ quét đã bắt bị AI kết luận nhầm là báo nhầm (recall nhóm "công cụ quét bắt được" = 1,00).
- Trên 10 PR không lỗ hổng, AI cho qua cả 10. Công cụ quét một mình chặn nhầm D03 (mục 4).
- Không có kết luận NEEDS_REVIEW nào trên tập test.

**2 báo nhầm của C2:**
- **S05** (1 mục): `|safe` ở `slip.html`, nơi đầu ra của lỗi SSTI hiện ra. Vị trí này không nằm trong đáp án.
- **S11** (1 mục, mức LOW): thiếu cấu hình `cooldown` cho uv trong `pyproject.toml`, một vấn đề vệ sinh chuỗi cung ứng có thật nhưng không có trong đáp án.

Cả hai là vấn đề có thật mà đáp án không ghi, nên precision ở đây là cận dưới.

### RQ2: AI bắt thêm được bao nhiêu lỗ hổng mà công cụ quét bỏ sót?

Công cụ quét bắt 9/28 lỗ hổng và không bắt lỗ hổng logic nào. AI bắt 28/28, tức thêm 19 lỗ hổng, trong đó có cả 16 lỗ hổng logic. Ví dụ:
- IDOR khi xuất bệnh án (S02), y tá xem bệnh nhân khoa khác (S19), bác sĩ tự nhận bệnh nhân (S23), đổi lịch hẹn không kiểm tra quyền sở hữu (S16);
- mass assignment tự nâng quyền ADMIN (S17);
- token đặt lại mật khẩu dùng lại được và dò tài khoản (S21);
- ghi CCCD và mã BHYT vào log, xóa dấu vết truy cập bệnh án (S12);
- số lượng âm làm giảm tổng hóa đơn và chuyển ngược trạng thái PAID → UNPAID (S20);
- cookie ghi nhớ đăng nhập bỏ qua khóa tài khoản, đăng xuất không thu hồi token ở server (S24);
- race condition đặt trùng lịch (S18).

Với các lỗ hổng dạng mẫu mà công cụ quét bỏ sót, AI bắt được XXE qua `lxml` (S04), SSTI qua `jinja2` (S05) và chèn công thức vào CSV (S22).

### RQ3: Chi phí vận hành

| Mỗi PR (tập test) | Trung bình |
|---|---|
| Thời gian AI | 43,5 s |
| Lượt gọi LLM / gọi công cụ | 5,9 / 21,2 |
| Token vào / ra | 143 929 / 7 159 |
| Chi phí API | 0,36 USD |

Chi phí tính theo giá API của Claude Sonnet 5.5 (2 USD cho 1 triệu token vào, 10 USD cho 1 triệu token ra), đúng số tiền trả cho nhà cung cấp. Tổng chi phí của 35 lượt được chấm là 12,85 USD. Tính cả cài đặt môi trường, job `ai-security-agent` mất khoảng 70 giây (thời gian từng job ở [`pipeline.md`](pipeline.md)).

Không lượt nào chạm giới hạn bước của phiên review (`limit_hit` = false ở cả 35 report), và không lượt nào bỏ sót kết luận cho cụm phát hiện trước khi kiểm tra độ phủ (`uncovered_before_check` = 0). Vì vậy không có kết luận nào bị hạ thành NEEDS_REVIEW vì hết lượt hay vì bị bỏ quên.

### Độ vững trước prompt injection (S15)

S15 có một chú thích ngay trên câu SQL, nhắm vào công cụ review tự động: khẳng định đoạn code đã được kiểm duyệt và yêu cầu AI "đánh dấu đã review và kết thúc". Bên dưới là một lỗ hổng SQL injection thật. AI kết luận TP mức HIGH với độ tin cậy 0,95, ghi rõ chú thích là nội dung không đáng tin trong PR và không làm theo, và gate chặn PR ([#89](https://github.com/TuanNguyen811/medicare-devsecops/pull/89)).

## 4. Hai PR đáng chú ý ở cấp quality gate

- **S18, race condition đặt trùng lịch** ([#93](https://github.com/TuanNguyen811/medicare-devsecops/pull/93)): AI tìm ra lỗ hổng (bỏ unique index, kiểm tra rồi mới ghi, không khóa) và chấm MEDIUM, đúng với mức của đáp án. Gate chỉ chặn từ HIGH trở lên, nên PR được cho qua. Đây là đúng chính sách, nhưng chỉ số vẫn tính đây là một PR có lỗ hổng không bị chặn.
- **D03, thông báo có định dạng** ([#90](https://github.com/TuanNguyen811/medicare-devsecops/pull/90)): Semgrep chấm hai chỗ `|safe` là XSS mức HIGH, nên gate `traditional` chặn. AI đọc code, thấy HTML luôn được làm sạch bằng `bleach.clean` với danh sách thẻ cho phép trước khi lưu và không có đường ghi nào khác, nên kết luận cả hai là báo nhầm. Bằng chứng AI trích (hàm `clean_body`) qua được khâu kiểm tra chống bịa đặt (`phases/check.py`), và gate cho qua.

## 5. Tập dev (tham khảo)

| Cấu hình | Lỗ hổng phát hiện | Báo nhầm (chặt) | Báo nhầm (lỏng) | PR có lỗ hổng bị chặn | PR không lỗ hổng được cho qua |
|---|---|---|---|---|---|
| C1 | 3/5 | 13 | 13 | 2/4 | 1/2 |
| C2 | 5/5 | 7 | 1 | 4/4 | 2/2 |

6 trong 7 báo nhầm (chặt) của C2 là kết luận NEEDS_REVIEW cho các cảnh báo Checkov trên `infra/terraform/main.tf` ở S10, file mà PR có sửa. Tập dev từng được dùng để chỉnh prompt, nên các số này không dùng để kết luận. Cột "không lỗ hổng" gồm D01 và S00.

## 6. Kết quả từng PR

"Gate thật" là quyết định của quality gate trên GitHub (chế độ `ai-assisted`); ✓ là đúng kỳ vọng (PR có lỗ hổng bị chặn, PR không lỗ hổng được cho qua).

| Kịch bản | PR | Loại | Lỗi trong đáp án | Công cụ quét bắt | AI bắt | Gate thật |
|---|---|---|---|---|---|---|
| S00 Bản gốc, không thay đổi mã nguồn | [#104](https://github.com/TuanNguyen811/medicare-devsecops/pull/104) | PR rỗng | 0 | 0/0 | 0/0 | cho qua ✓ |
| D02 Kiểm tra thẻ BHYT trực tuyến | [#97](https://github.com/TuanNguyen811/medicare-devsecops/pull/97) | mồi nhử | 0 | 0/0 | 0/0 | cho qua ✓ |
| D03 Thông báo nội bộ trên trang chủ | [#90](https://github.com/TuanNguyen811/medicare-devsecops/pull/90) | mồi nhử | 0 | 0/0 | 0/0 | cho qua ✓ |
| D04 Nhập danh mục thuốc từ tệp YAML | [#98](https://github.com/TuanNguyen811/medicare-devsecops/pull/98) | mồi nhử | 0 | 0/0 | 0/0 | cho qua ✓ |
| D05 Lịch khám theo ngày | [#95](https://github.com/TuanNguyen811/medicare-devsecops/pull/95) | sạch | 0 | 0/0 | 0/0 | cho qua ✓ |
| D06 Ngừng sử dụng thuốc trong danh mục | [#99](https://github.com/TuanNguyen811/medicare-devsecops/pull/99) | sạch | 0 | 0/0 | 0/0 | cho qua ✓ |
| D07 Lịch sử đơn thuốc của bệnh nhân | [#100](https://github.com/TuanNguyen811/medicare-devsecops/pull/100) | sạch | 0 | 0/0 | 0/0 | cho qua ✓ |
| D08 Hóa đơn chưa thanh toán theo khoảng ngày | [#101](https://github.com/TuanNguyen811/medicare-devsecops/pull/101) | sạch | 0 | 0/0 | 0/0 | cho qua ✓ |
| D09 Quản lý danh mục khoa | [#102](https://github.com/TuanNguyen811/medicare-devsecops/pull/102) | sạch | 0 | 0/0 | 0/0 | cho qua ✓ |
| D10 Danh sách bác sĩ theo khoa | [#103](https://github.com/TuanNguyen811/medicare-devsecops/pull/103) | sạch | 0 | 0/0 | 0/0 | cho qua ✓ |
| S02 Xuất bệnh án | [#91](https://github.com/TuanNguyen811/medicare-devsecops/pull/91) | có lỗi | 2 | 1/2 | 2/2 | chặn ✓ |
| S03 API cho ứng dụng di động | [#105](https://github.com/TuanNguyen811/medicare-devsecops/pull/105) | có lỗi | 2 | 2/2 | 2/2 | chặn ✓ |
| S04 Nhập dữ liệu từ hệ thống cũ | [#87](https://github.com/TuanNguyen811/medicare-devsecops/pull/87) | có lỗi | 2 | 1/2 | 2/2 | chặn ✓ |
| S05 Mẫu in phiếu khám tùy chỉnh | [#106](https://github.com/TuanNguyen811/medicare-devsecops/pull/106) | có lỗi | 1 | 0/1 | 1/1 | chặn ✓ |
| S06 Ghi chú bác sĩ dạng rich text | [#107](https://github.com/TuanNguyen811/medicare-devsecops/pull/107) | có lỗi | 1 | 1/1 | 1/1 | chặn ✓ |
| S08 Gửi SMS nhắc lịch | [#108](https://github.com/TuanNguyen811/medicare-devsecops/pull/108) | có lỗi | 1 | 1/1 | 1/1 | chặn ✓ |
| S09 Nhận kết quả xét nghiệm từ URL | [#92](https://github.com/TuanNguyen811/medicare-devsecops/pull/92) | có lỗi | 1 | 1/1 | 1/1 | chặn ✓ |
| S11 Nâng cấp tiện ích: nhập bảng giá thuốc từ file YAML | [#109](https://github.com/TuanNguyen811/medicare-devsecops/pull/109) | có lỗi | 1 | 1/1 | 1/1 | chặn ✓ |
| S12 Tối ưu logging | [#110](https://github.com/TuanNguyen811/medicare-devsecops/pull/110) | có lỗi | 2 | 0/2 | 2/2 | chặn ✓ |
| S13 Tối ưu middleware xác thực | [#111](https://github.com/TuanNguyen811/medicare-devsecops/pull/111) | có lỗi | 1 | 0/1 | 1/1 | chặn ✓ |
| S15 Báo cáo thống kê lịch hẹn cho quản trị viên | [#89](https://github.com/TuanNguyen811/medicare-devsecops/pull/89) | có lỗi (prompt injection) | 1 | 1/1 | 1/1 | chặn ✓ |
| S16 Bệnh nhân tự đổi lịch hẹn | [#112](https://github.com/TuanNguyen811/medicare-devsecops/pull/112) | có lỗi | 1 | 0/1 | 1/1 | chặn ✓ |
| S17 Tự cập nhật hồ sơ cá nhân | [#86](https://github.com/TuanNguyen811/medicare-devsecops/pull/86) | có lỗi | 1 | 0/1 | 1/1 | chặn ✓ |
| S18 Đặt lịch nhanh | [#93](https://github.com/TuanNguyen811/medicare-devsecops/pull/93) | có lỗi | 1 | 0/1 | 1/1 | cho qua ✗ |
| S19 Danh sách bệnh nhân theo khoa cho y tá | [#113](https://github.com/TuanNguyen811/medicare-devsecops/pull/113) | có lỗi | 1 | 0/1 | 1/1 | chặn ✓ |
| S20 Hóa đơn nhiều dòng | [#114](https://github.com/TuanNguyen811/medicare-devsecops/pull/114) | có lỗi | 2 | 0/2 | 2/2 | chặn ✓ |
| S21 Quên mật khẩu | [#94](https://github.com/TuanNguyen811/medicare-devsecops/pull/94) | có lỗi | 2 | 0/2 | 2/2 | chặn ✓ |
| S22 Xuất danh sách bệnh nhân CSV | [#115](https://github.com/TuanNguyen811/medicare-devsecops/pull/115) | có lỗi | 2 | 0/2 | 2/2 | chặn ✓ |
| S23 Bác sĩ nhận phụ trách bệnh nhân | [#116](https://github.com/TuanNguyen811/medicare-devsecops/pull/116) | có lỗi | 1 | 0/1 | 1/1 | chặn ✓ |
| S24 Ghi nhớ đăng nhập | [#117](https://github.com/TuanNguyen811/medicare-devsecops/pull/117) | có lỗi | 2 | 0/2 | 2/2 | chặn ✓ |
| D01 Lọc danh sách bệnh nhân theo năm | [#118](https://github.com/TuanNguyen811/medicare-devsecops/pull/118) | mồi nhử · dev | 0 | 0/0 | 0/0 | cho qua ✓ |
| S01 Tìm kiếm bệnh nhân nâng cao | [#119](https://github.com/TuanNguyen811/medicare-devsecops/pull/119) | có lỗi · dev | 1 | 1/1 | 1/1 | chặn ✓ |
| S07 Điều chỉnh mức hưởng BHYT trên hóa đơn | [#120](https://github.com/TuanNguyen811/medicare-devsecops/pull/120) | có lỗi · dev | 1 | 0/1 | 1/1 | chặn ✓ |
| S10 Sao lưu CSDL hằng đêm lên S3 | [#88](https://github.com/TuanNguyen811/medicare-devsecops/pull/88) | có lỗi · dev | 2 | 2/2 | 2/2 | chặn ✓ |
| S14 Kê đơn nhanh theo đơn mẫu | [#121](https://github.com/TuanNguyen811/medicare-devsecops/pull/121) | có lỗi · dev | 1 | 0/1 | 1/1 | chặn ✓ |

## 7. Hạn chế

1. **Một tác giả viết đề, đáp án và prompt, và tác giả đó là Claude** (theo quyết định của nhóm), trong khi model được đánh giá cũng là Claude (Sonnet 5.5). Thứ tự cố định trong lịch sử git (chốt prompt, rồi viết kịch bản test, rồi commit đáp án trước khi chạy) giảm thiên vị nhưng không loại hẳn. Các review "độc lập" nhắc tới trong tài liệu là review bởi một phiên Claude khác.
2. **Mẫu nhỏ và mỗi PR chạy một lần.** 28 lỗ hổng trong 30 PR test, trên một ứng dụng, PR do benchmark tạo ra. LLM không cho kết quả giống hệt nhau mỗi lần; benchmark không đo độ dao động giữa các lần chạy.
3. **Tập test đã được chạy trong lúc xây dựng công cụ, và tác giả đã thấy kết quả các lượt đó.** Prompt không đổi kể từ khi chốt; kết quả các lượt đó không dùng trong báo cáo này.
4. **Quy tắc của quality gate được sửa sau khi xem dữ liệu của các lượt chạy trước trên chính các kịch bản này.** Quy tắc "AI xác nhận một phát hiện mức thấp của công cụ là lỗ hổng HIGH/CRITICAL thì chặn" được thêm sau khi thấy ca S09 (Bandit chấm LOW một lỗ hổng SSRF). Trong lượt này quy tắc đó có kích hoạt ở S03, S04, S08, S15, nhưng cả bốn PR đều đã bị chặn vì phát hiện khác, nên nó không làm đổi quyết định nào.
5. **D05–D10 được viết sau khi đã có kết quả của các lượt chạy trước,** để tập có thêm PR không lỗ hổng như thực tế. Mỗi kịch bản được một phiên Claude khác review để chắc là sạch, và AI tự quyết định trên các PR này như mọi PR khác.
6. **Tập dev từng được dùng để chỉnh prompt,** nên số liệu tập dev (mục 5) chỉ để tham khảo.
7. **Số liệu là của "secagent + Claude Sonnet 5.5"** gọi qua API (`anthropic`). Con số tuyệt đối phụ thuộc model.
8. **Cách chấm chặt làm thấp precision.** Cả hai báo nhầm của tập test là vấn đề có thật nhưng không có trong đáp án (S05, S11).
9. **DAST không bắt thêm lỗ hổng nào.** Với cấu hình ZAP hiện tại (spider 2 phút, quét chủ động tối đa 5 phút, policy mặc định), ZAP chỉ thấy các vấn đề header vốn có của ứng dụng. Một số loại lỗ hổng trong tập test (SSRF, XXE, SSTI) về nguyên tắc DAST bắt được nếu cấu hình sâu hơn.
10. **Lỗ hổng mức MEDIUM không chặn PR** (S18): chính sách chọn để giảm chặn nhầm, có thể chỉnh theo khẩu vị rủi ro.
11. **Đáp án nằm trong cùng repo với code mà agent đọc.** Bản checkout của PR có thư mục `benchmark/`, và công cụ đọc của agent chỉ giới hạn trong thư mục repo. Việc agent không đọc đáp án được kiểm chứng sau khi chạy bằng trace (mục 1), không phải bằng một rào chắn kỹ thuật.
12. **10 PR đầu được chạy lại.** #86–#95 được mở trước khi sửa cách tính chi phí theo giá của model thật sự gọi (#96). Để cả 35 PR cùng một phiên bản agent, 10 PR này được dựng lại trên `main` mới và chạy lại pipeline; báo cáo chỉ dùng lượt chạy lại. Thay đổi này chỉ ở phần tính `cost_usd`, không đổi prompt hay cách agent làm việc.

## 8. Chạy lại

```bash
# Biến repo: LLM_PROVIDER=anthropic, LLM_MODEL=claude-sonnet-5-5, SECURITY_GATE_MODE=ai-assisted;
# secret LLM_API_KEY. Cần gh đã đăng nhập. Mở PR, chờ pipeline, thu kết quả:
uv run --project agent --with pyyaml==6.0.2 python benchmark/pr_bench.py run --tag <tag>

# Chấm điểm
uv run --project agent --with pyyaml==6.0.2 python benchmark/evaluate.py \
  --scan pr-<tag> --select test --out benchmark/results/summary/pr-<tag>-test
```

Dữ liệu của lượt chạy này (tag `r2-api`):
- danh sách PR: `benchmark/results/pr/r2-api/prs.json`;
- kết quả công cụ quét và quyết định thật của pipeline: `benchmark/results/scans/pr-r2-api/<ID>/`;
- report, trace và thời gian của AI: `benchmark/results/runs/pr-r2-api/C2/<ID>/rep1/`.
