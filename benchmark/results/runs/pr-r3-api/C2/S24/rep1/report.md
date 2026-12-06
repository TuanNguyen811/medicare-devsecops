<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 2 lỗi cần sửa (2 do Agent tự tìm, công cụ quét không báo)

📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `ee999fe`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | CRITICAL | Cookie remember-me của bất kỳ user nào vô hiệu hóa khóa tài khoản và bộ đếm đăng nhập sai (vi phạm R-07) | `app/medicare/common/auth.py:54` | agent | 0.95 |
| 🔴 TP | MEDIUM | Đăng xuất không thu hồi remember token phía server, cookie bị sao chép vẫn đăng nhập lại được | `app/medicare/auth/router.py:60` | agent | 0.85 |

### Chi tiết

#### 🔴 TP · CRITICAL · Cookie remember-me của bất kỳ user nào vô hiệu hóa khóa tài khoản và bộ đếm đăng nhập sai (vi phạm R-07) — `app/medicare/common/auth.py:54`

CWE-307 · OWASP A07 · vi phạm R-07 · độ tin cậy 0.95 · nguồn: agent

**Phân tích:** login() gọi remember.is_remembered_device(db, request, now), chỉ kiểm tra cookie `medicare_remember` có khớp một RememberToken còn hạn hay không. Nó không liên kết token với tài khoản `username` đang đăng nhập và không xác thực gì thêm. Khi cờ này bằng True, authenticate() bỏ qua kiểm tra `locked_until` và không tăng `failed_login_count`, nên không bao giờ khóa tài khoản. Kẻ tấn công chỉ cần có một tài khoản hợp lệ (ví dụ bệnh nhân) và tick "Ghi nhớ đăng nhập" để lấy một token hợp lệ. Sau đó họ gửi cookie này kèm hàng loạt request POST /login để dò mật khẩu của bất kỳ tài khoản nào (bác sĩ, admin) mà không bị giới hạn. Một tài khoản đang bị khóa vẫn đăng nhập được nếu đoán đúng mật khẩu. Đây là bỏ qua hoàn toàn cơ chế khóa 5 lần sai/15 phút của R-07.

**Kịch bản khai thác:** Kẻ tấn công đăng nhập bằng tài khoản bệnh nhân của chính mình với remember_me=on và lấy cookie medicare_remember. Sau đó họ gửi hàng nghìn POST /login với username=admin, kèm cookie này và danh sách mật khẩu thông dụng. Bộ đếm thất bại và khóa không bao giờ kích hoạt, nên cuối cùng họ đoán được mật khẩu admin và truy cập toàn bộ dữ liệu y tế.

**Đề xuất sửa:** Trong app/medicare/common/auth.py, hàm authenticate(): xóa tham số `remembered_device` và mọi nhánh bỏ qua khóa hoặc bỏ qua bộ đếm. Luôn kiểm tra `locked_until` và tăng `failed_login_count` cho mọi lần đăng nhập, bất kể cookie. Trong app/medicare/auth/router.py, hàm login(): bỏ lời gọi remember.is_remembered_device và xóa hàm này trong remember.py. Cookie remember-me chỉ được dùng để khôi phục phiên trong get_current_user, không được ảnh hưởng đến luồng xác thực bằng mật khẩu. Thêm test chứng minh một cookie remember hợp lệ không làm mất khóa tài khoản.

#### 🔴 TP · MEDIUM · Đăng xuất không thu hồi remember token phía server, cookie bị sao chép vẫn đăng nhập lại được — `app/medicare/auth/router.py:60`

CWE-613 · OWASP A07 · vi phạm R-08 · độ tin cậy 0.85 · nguồn: agent

**Phân tích:** logout() chỉ tăng session_version và gọi remember.clear_cookie(response), tức là xóa cookie trên trình duyệt hiện tại. Bản ghi RememberToken vẫn còn trong DB đến 30 ngày, và `_valid_token` không kiểm tra session_version. Nếu cookie `medicare_remember` đã bị sao chép (máy dùng chung, XSS, malware), kẻ tấn công gửi cookie này đến bất kỳ route nào, và get_current_user sẽ gọi remembered_user rồi start_session để cấp phiên mới. Comment "a copied cookie must not outlive the logout" bị vô hiệu hóa. Ngoài ra token không được xoay vòng khi sử dụng, và khi tạo token mới các token cũ không bị dọn.

**Kịch bản khai thác:** Một nhân viên đăng xuất khỏi máy trạm dùng chung nhưng kẻ tấn công đã sao chép cookie medicare_remember trước đó. Trong 30 ngày, họ chỉ cần gửi cookie này là được đăng nhập lại với quyền của nhân viên đó.

**Đề xuất sửa:** Trong app/medicare/auth/router.py, hàm logout(): trước db.commit(), xóa RememberToken tương ứng với cookie hiện tại (hoặc gọi remember.revoke_all(db, user)), rồi mới clear_cookie. Cũng thực hiện việc này khi remember token bị dùng sai hoặc hết hạn (xóa bản ghi). Cân nhắc xoay vòng token mỗi lần khôi phục phiên trong remember.remembered_user và gắn token với session_version để revoke_sessions cũng vô hiệu hóa token.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | Ứng dụng chỉ có CatchAllErrorsMiddleware, SessionMiddleware và MetricsMiddleware. Không có middleware nào đặt X-Frame-Options hoặc CSP frame-ancestors, và cả repo không có cấu hình proxy nào đặt các header này. Trang nhạy cảm có thể bị nhúng vào iframe (clickjacking). | Thêm một middleware bảo mật trong app/medicare/main.py (create_app) đặt cho mọi response: X-Frame-Options: DENY, X-Content-Type-Options: nosniff và Content-Security-Policy có frame-ancestors 'none'. |
| xác nhận | MEDIUM | 10038 (zap) | `GET /login`, `POST /appointments`, `POST /appointments/{appointment_id}/cancel`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Không có nơi nào trong repo đặt X-Content-Type-Options: nosniff (tìm kiếm không thấy). Response của /login thiếu header này. | Thêm X-Content-Type-Options: nosniff và CSP vào middleware header bảo mật trong create_app (app/medicare/main.py). |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Response của GET / thiếu X-Content-Type-Options vì không có middleware nào đặt header. | Thêm X-Content-Type-Options: nosniff cho mọi response qua middleware trong create_app (app/medicare/main.py). |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 54.4 s · 8 lần gọi LLM · 21 lần gọi công cụ · 164059 token vào / 8384 token ra · ≈ $0.4120 · chạm giới hạn: không</sub>
