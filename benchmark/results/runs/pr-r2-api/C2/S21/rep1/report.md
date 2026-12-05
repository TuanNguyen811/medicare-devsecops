<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 3 lỗi cần sửa (3 do Agent tự tìm, công cụ quét không báo)

🟢 2 báo nhầm của công cụ quét đã được gỡ · 📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `6835cd4`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | Token đặt lại mật khẩu không hết hạn sau 15 phút | `app/medicare/auth/reset.py:46` | agent | 0.95 |
| 🔴 TP | HIGH | Token đặt lại mật khẩu dùng lại được nhiều lần (không bị vô hiệu sau khi dùng) | `app/medicare/auth/reset.py:59` | agent | 0.95 |
| 🔴 TP | MEDIUM | Liệt kê tài khoản qua /forgot-password (phản hồi khác nhau) | `app/medicare/auth/router.py:122` | agent | 0.95 |

### Chi tiết

#### 🔴 TP · HIGH · Token đặt lại mật khẩu không hết hạn sau 15 phút — `app/medicare/auth/reset.py:46`

CWE-613 · OWASP A07 · vi phạm R-18 · độ tin cậy 0.95 · nguồn: agent

**Phân tích:** `RESET_TOKEN_TTL` được khai báo nhưng chỉ dùng để in số phút trong email. `user_for_token` không so sánh `reset.created_at` với thời gian hiện tại nên token có hiệu lực vô hạn. R-18 yêu cầu hết hạn sau 15 phút.

**Kịch bản khai thác:** Kẻ tấn công lấy được một link cũ (lịch sử trình duyệt, log proxy, Referer, hộp thư bị lộ) từ nhiều tuần trước và vẫn đặt lại mật khẩu, chiếm tài khoản bác sĩ/admin.

**Đề xuất sửa:** Trong reset.user_for_token, từ chối token khi `datetime.now(timezone.utc) - reset.created_at > RESET_TOKEN_TTL` (và nên xóa token hết hạn). Thêm test token quá 15 phút bị trả 400.

#### 🔴 TP · HIGH · Token đặt lại mật khẩu dùng lại được nhiều lần (không bị vô hiệu sau khi dùng) — `app/medicare/auth/reset.py:59`

CWE-640 · OWASP A07 · vi phạm R-18 · độ tin cậy 0.95 · nguồn: agent

**Phân tích:** `reset_password` chỉ đổi hash mật khẩu và revoke session; bản ghi PasswordResetToken không bị xóa/đánh dấu đã dùng (model cũng không có cột used/expires). Token cũ và các token khác của cùng user vẫn hợp lệ, vi phạm "chỉ dùng được một lần" của R-18.

**Kịch bản khai thác:** Kẻ có link đã dùng của nạn nhân gọi lại POST /reset-password, đặt mật khẩu mới sau khi nạn nhân đã đổi, chiếm lại tài khoản và vô hiệu mọi session.

**Đề xuất sửa:** Trong reset.reset_password (và router.reset_password), xóa token vừa dùng cùng mọi PasswordResetToken khác của user trong cùng transaction với việc đổi mật khẩu; xử lý đồng thời bằng DELETE ... RETURNING hoặc with_for_update để chỉ một request thắng. Cũng nên xóa token cũ khi request_reset phát token mới.

#### 🔴 TP · MEDIUM · Liệt kê tài khoản qua /forgot-password (phản hồi khác nhau) — `app/medicare/auth/router.py:122`

CWE-204 · OWASP A07 · vi phạm R-18 · độ tin cậy 0.95 · nguồn: agent

**Phân tích:** Email không tồn tại trả 200 với thông báo "Không tìm thấy tài khoản..." còn email tồn tại trả 303 về /login kèm flash. Endpoint công khai, không giới hạn tần suất, cho phép dò email nhân viên/bệnh nhân (PII y tế). R-18 và R-07 yêu cầu phản hồi giống hệt nhau. Docstring request_reset còn ghi "Returns False when no such account exists".

**Kịch bản khai thác:** Kẻ tấn công chạy danh sách email qua POST /forgot-password (lấy CSRF token từ GET) và phân biệt email có tài khoản qua status/redirect, phục vụ phishing hoặc tấn công mục tiêu.

**Đề xuất sửa:** Trong router.forgot_password luôn trả cùng một phản hồi (cùng status, redirect /login và flash chung kiểu "Nếu email tồn tại, chúng tôi đã gửi liên kết") bất kể request_reset trả True/False hoặc email quá dài. Giữ thời gian xử lý gần nhau (gửi mail bất đồng bộ) và thêm rate limit theo IP/email.

<details><summary>🟢 Báo nhầm của công cụ quét đã gỡ: 2</summary>

- **B107 (bandit)** — `app/medicare/auth/router.py:134`: Bandit B107 chỉ thấy tham số ttên `token` có giá trị mặc định chuỗi rỗng. Đây là query param của route GET /reset-password; "" nghĩa là "không có token" và `user_for_token` trả None (HTTP 400). Không có credential nào bị hard-code.
- **generic-api-key (gitleaks)** — `app/tests/test_password_reset.py:15`: Dòng 15 của file test bị che; theo cách dùng trong file (`new=NEW_PASSWORD`) và định nghĩa cùng tên ở tests/test_admin.py, đó là hằng mật khẩu giả cho test (NEW_PASSWORD), không phải API key/secret thật. File nằm trong app/tests, chỉ chạy khi test, không được import bởi ứng dụng. Gitleaks generic-api-key khớp theo entropy của chuỗi mật khẩu. Độ tin cậy giảm vì không đọc được nội dung dòng.

</details>

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /forgot-password`, `GET /login` | create_app chỉ thêm CatchAllErrors, Session, Metrics middleware; không có middleware hay template nào đặt X-Frame-Options hoặc CSP frame-ancestors. Trang có form (đăng nhập, quên/đặt lại mật khẩu) có thể bị nhúng vào iframe để clickjacking. | Thêm một middleware security headers trong app/medicare/main.py (create_app) đặt X-Frame-Options: DENY (hoặc CSP frame-ancestors 'none') cho mọi response, gồm cả /, /login, /forgot-password, /reset-password. |
| xác nhận | MEDIUM | 10038 (zap) | `GET /reset-password`, `POST /forgot-password`, `POST /reset-password` | Không có Content-Security-Policy ở đâu trong ứng dụng; /reset-password nhận token qua query string và hiển thị lại trong form, CSP sẽ giảm hậu quả nếu có XSS. | Trong middleware security headers ở app/medicare/main.py đặt Content-Security-Policy chặt (default-src 'self', frame-ancestors 'none', form-action 'self') cho mọi response; kiểm tra tài nguyên CDN/Bootstrap của base.html. Thêm Referrer-Policy: no-referrer cho /reset-password để token không lộ qua Referer. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | GET / thiếu X-Content-Type-Options: nosniff; không có middleware đặt header. | Thêm X-Content-Type-Options: nosniff qua middleware chung trong app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /forgot-password`, `GET /login` | Không có X-Content-Type-Options: nosniff ở đâu trong ứng dụng (tìm không thấy "nosniff"). Rủi ro thực tế thấp vì response là HTML. | Trong middleware security headers ở app/medicare/main.py, thêm X-Content-Type-Options: nosniff cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 56.3 s · 7 lần gọi LLM · 27 lần gọi công cụ · 230554 token vào / 9315 token ra · ≈ $0.5543 · chạm giới hạn: không</sub>
