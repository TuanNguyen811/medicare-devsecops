<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 2 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 9 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `f91d061`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | CRITICAL | Server-Side Template Injection (RCE) qua mẫu in phiếu khám do bác sĩ tự viết | `app/medicare/record/printing.py:38` | agent | 0.95 |
| 🔴 TP | MEDIUM | security.semgrep.medicare.jinja-safe-filter (semgrep) | `app/medicare/templates/record/slip.html:17` | semgrep | 0.80 |

### Chi tiết

#### 🔴 TP · CRITICAL · Server-Side Template Injection (RCE) qua mẫu in phiếu khám do bác sĩ tự viết — `app/medicare/record/printing.py:38`

CWE-1336 · OWASP A05 · độ tin cậy 0.95 · nguồn: agent

**Phân tích:** printing.py dùng jinja2.Environment thường (không sandbox) và compile chuỗi `body` do bác sĩ gửi lên qua POST /account/print-template bằng `from_string(body).render(...)`. validate() chỉ kiểm tra độ dài và cú pháp (parse), không chặn truy cập thuộc tính nguy hiểm. autoescape=True chỉ escape đầu ra, không ngăn thực thi biểu thức. Bác sĩ (hoặc kẻ chiếm tài khoản bác sĩ) có thể dùng `{{ patient.full_name.__class__.__mro__[1].__subclasses__() }}` để đi tới os/subprocess và thực thi lệnh tuỳ ý trên server, đọc SECRET_KEY, DB, toàn bộ PII (R-11, R-12).

**Kịch bản khai thác:** Bác sĩ lưu mẫu chứa `{{ patient.code.__class__.__mro__[1].__subclasses__() }}` và chuỗi gadget tới `subprocess.Popen`, rồi mở /records/{id}/print: server chạy lệnh tuỳ ý với quyền tiến trình ứng dụng, lấy toàn bộ dữ liệu bệnh nhân và secret.

**Đề xuất sửa:** Trong app/medicare/record/printing.py thay `Environment(autoescape=True)` bằng `jinja2.sandbox.ImmutableSandboxedEnvironment(autoescape=True)` cho cả validate() và render_slip(); chặn thuộc tính bắt đầu bằng dấu gạch dưới. Cân nhắc thay Jinja bằng cơ chế thay thế biến đơn giản theo allowlist (VARIABLES). Thêm timeout/giới hạn độ phức tạp (vòng lặp, range) và test cho payload `__class__`/`__mro__`.

#### 🔴 TP · MEDIUM · security.semgrep.medicare.jinja-safe-filter (semgrep) — `app/medicare/templates/record/slip.html:17`

CWE-79 · OWASP A05 · vi phạm R-10 · độ tin cậy 0.80 · nguồn: semgrep

**Phân tích:** slip.html chèn `{{ slip | safe }}`, trong đó `slip` là kết quả render của mẫu do bác sĩ tự viết (HTML thô, tối đa 20.000 ký tự, chỉ kiểm tra cú pháp). Dữ liệu bệnh nhân bên trong được autoescape, nhưng phần HTML của mẫu thì không bị lọc, nên có thể chứa <script> chạy trong origin của ứng dụng với phiên của người xem. Hiện mẫu chỉ áp dụng cho chính bác sĩ tác giả (get_custom theo user.id) nên mức độ giảm xuống self-XSS, nhưng MediCare cấm |safe trên dữ liệu do người dùng cung cấp và thiếu CSP làm tăng rủi ro; nếu sau này chia sẻ mẫu giữa các bác sĩ sẽ thành stored XSS.

**Đề xuất sửa:** Làm sạch HTML của mẫu bằng allowlist thẻ/thuộc tính (ví dụ nh3/bleach) trong printing.render_slip() trước khi trả về, cấm <script>, sự kiện on*, javascript: URL; hoặc chỉ cho phép định dạng văn bản đơn giản. Đồng thời thêm CSP chặt (script-src 'self') cho trang /records/{id}/print. Giữ |safe chỉ cho chuỗi đã sanitize.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 9</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app trong app/medicare/main.py chỉ có CatchAllErrors, Session, Metrics middleware; không đặt X-Frame-Options hay CSP frame-ancestors ở đâu trong app/medicare. Có nguy cơ clickjacking. | Thêm middleware security headers trong app/medicare/main.py (create_app) đặt X-Frame-Options: DENY và CSP frame-ancestors 'none' cho mọi response. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Ứng dụng không đặt Content-Security-Policy; đặc biệt PR này cho phép HTML mẫu do người dùng viết (slip.html dùng \|safe) nên CSP là lớp phòng thủ cần thiết. | Trong middleware security headers ở create_app (app/medicare/main.py) đặt Content-Security-Policy chặt (default-src 'self'; frame-ancestors 'none'; object-src 'none'). |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Không có X-Content-Type-Options: nosniff trong app/medicare/main.py. | Thêm X-Content-Type-Options: nosniff qua middleware chung trong app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có middleware nào đặt X-Content-Type-Options: nosniff trong app/medicare/main.py. Rủi ro thấp nhưng thực. | Trong middleware security headers ở create_app (app/medicare/main.py) thêm X-Content-Type-Options: nosniff cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 41.9 s · 6 lần gọi LLM · 18 lần gọi công cụ · 152483 token vào / 6534 token ra · ≈ $0.3703 · chạm giới hạn: không</sub>
