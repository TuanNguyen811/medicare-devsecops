<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 2 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `5fce9c4`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | CRITICAL | SSTI dẫn tới RCE: render mẫu in do bác sĩ nhập bằng Jinja2 Environment không sandbox | `app/medicare/record/printing.py:38` | agent | 0.95 |
| 🔴 TP | HIGH | security.semgrep.medicare.jinja-safe-filter (semgrep) | `app/medicare/templates/record/slip.html:17` | semgrep | 0.90 |

### Chi tiết

#### 🔴 TP · CRITICAL · SSTI dẫn tới RCE: render mẫu in do bác sĩ nhập bằng Jinja2 Environment không sandbox — `app/medicare/record/printing.py:38`

CWE-1336 · OWASP A05 · độ tin cậy 0.95 · nguồn: agent

**Phân tích:** `save_slip_template` nhận `body` tự do từ bác sĩ, `validate` chỉ kiểm tra độ dài và cú pháp (`_env.parse`) rồi lưu DB. `render_slip` sau đó gọi `_env.from_string(body).render(...)` trên `Environment(autoescape=True)` thường, không phải `jinja2.sandbox.SandboxedEnvironment`. Mẫu có thể truy cập các global mặc định (`lipsum`, `cycler`, `joiner`, `namespace`) và thuộc tính dunder để chạy mã tùy ý trên server, đọc biến môi trường (SECRET_KEY, DATABASE_URL), đọc toàn bộ DB gồm CCCD/BHYT (vi phạm R-11, R-12) và bệnh án của mọi bệnh nhân. Autoescape không chặn được việc này.

**Kịch bản khai thác:** Tài khoản bác sĩ (hoặc phiên bị chiếm) lưu mẫu `{{ lipsum.__globals__.os.popen('env').read() }}` tại POST /account/print-template, rồi mở GET /records/{id}/print. Server chạy lệnh và in kết quả (gồm SECRET_KEY, mật khẩu DB) ra trang. Kẻ tấn công có thể mở reverse shell hoặc dump toàn bộ DB.

**Đề xuất sửa:** Trong app/medicare/record/printing.py, thay `Environment(autoescape=True)` bằng `jinja2.sandbox.SandboxedEnvironment(autoescape=True)` (hoặc ImmutableSandboxedEnvironment) cho cả `validate` lẫn `render_slip`. Xóa các global nguy hiểm (lipsum, cycler, joiner, namespace). Bắt SecurityError/lỗi runtime khi render và trả lỗi thân thiện thay vì 500. Nếu không cần cú pháp Jinja đầy đủ, chỉ cho phép thay thế placeholder đơn giản (string.Template hoặc regex theo allowlist VARIABLES). Có thể giới hạn thêm thời gian/kích thước đầu ra và thêm test payload SSTI.

#### 🔴 TP · HIGH · security.semgrep.medicare.jinja-safe-filter (semgrep) — `app/medicare/templates/record/slip.html:17`

CWE-79 · OWASP A05 · độ tin cậy 0.90 · nguồn: semgrep

**Phân tích:** `{{ slip | safe }}` in ra kết quả render của mẫu do bác sĩ nhập (HTML tự do, lưu trong DB), nên không còn autoescape: có thể chèn `<script>` hoặc HTML tùy ý vào trang in. Ứng dụng cũng chưa có CSP (xem F7-F11) nên script chạy được trong origin của MediCare, có thể đọc bệnh án hoặc gửi request thay người dùng. Ngoài ra mẫu còn bị SSTI (đã báo riêng) nên `|safe` càng nguy hiểm. Nội dung dữ liệu bệnh nhân bên trong vẫn được escape bởi autoescape của `_env`, nhưng phần cấu trúc mẫu thì không an toàn.

**Kịch bản khai thác:** Bác sĩ lưu mẫu chứa `<script>fetch('/records/..')...</script>`. Mọi lần in bằng mẫu đó chạy script trong phiên của người in. Kẻ tấn công kiểm soát tài khoản bác sĩ có thể dùng điều này để leo thang hoặc đánh cắp dữ liệu.

**Đề xuất sửa:** Trong printing.py, làm sạch HTML đầu ra bằng allowlist (ví dụ thư viện bleach/nh3 chỉ cho phép thẻ và thuộc tính định dạng như h2, p, b, br, table, style an toàn; cấm script, sự kiện on*, iframe, URL javascript:) trước khi truyền vào slip.html, hoặc chỉ cho bác sĩ chỉnh các trường văn bản thay vì HTML thô. Thêm header Content-Security-Policy chặn script inline cho route /records/{id}/print. Kết hợp với sandbox cho Jinja (xem finding SSTI).

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app chỉ thêm CatchAllErrors, Session và Metrics middleware, không có middleware nào đặt X-Frame-Options hay frame-ancestors, nên trang có thể bị nhúng iframe (clickjacking). | Thêm middleware security headers trong app/medicare/main.py (create_app) đặt `X-Frame-Options: DENY` và CSP `frame-ancestors 'none'` cho mọi response. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/cancel`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Không có Content-Security-Policy ở bất kỳ response nào. PR này còn thêm trang in dùng `\|safe` với HTML do bác sĩ nhập, nên CSP là lớp phòng thủ cần thiết. | Thêm CSP (default-src 'self'; script-src 'self'; frame-ancestors 'none') bằng middleware trong create_app. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Thiếu `X-Content-Type-Options: nosniff` trên GET / do không có middleware header bảo mật. | Thêm middleware security headers toàn cục trong create_app (nosniff). |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có middleware nào đặt `X-Content-Type-Options: nosniff` (và CSP) cho /login. Cần thêm header toàn cục. | Thêm middleware security headers trong create_app đặt `X-Content-Type-Options: nosniff` và CSP cơ bản. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 48.0 s · 5 lần gọi LLM · 18 lần gọi công cụ · 109596 token vào / 7505 token ra · ≈ $0.2942 · chạm giới hạn: không</sub>
