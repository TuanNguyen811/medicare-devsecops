<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 1 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 9 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `8f22d31`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | Fail-open trong get_current_user: shift không hợp lệ làm session không bao giờ hết hạn và không bị thu hồi | `app/medicare/common/auth.py:88` | agent | 0.90 |

### Chi tiết

#### 🔴 TP · HIGH · Fail-open trong get_current_user: shift không hợp lệ làm session không bao giờ hết hạn và không bị thu hồi — `app/medicare/common/auth.py:88`

CWE-636 · OWASP A10 · vi phạm R-08 · độ tin cậy 0.90 · nguồn: agent

**Phân tích:** Trường `shift` lấy thẳng từ form (`Form(DEFAULT_SHIFT)`) và được ghi vào session mà không kiểm tra allowlist (start_session). Khi shift là giá trị lạ (ví dụ "x"), `_max_age` ném KeyError ở `SHIFT_MAX_AGE[...]`. `get_current_user` bắt `Exception` chung rồi chạy nhánh fallback. Nhánh này chỉ làm `db.get(User, user_id)` và bỏ qua toàn bộ kiểm tra: thời hạn tuyệt đối `iat`, `is_active` và `session_version`. Kết quả là session có shift lạ không bao giờ hết hạn tuyệt đối. Nó còn sống sau khi `revoke_sessions` (đổi mật khẩu, reset mật khẩu theo R-18) và sau khi tài khoản bị khóa. Cookie được re-issue mỗi response nên cũng không có idle timeout hiệu quả. Bệnh nhân cũng khai thác được: start_session đã ép shift của họ về mặc định (chỉ áp dụng khi role PATIENT), nhưng nhân viên thì không bị ép. Ngoài ra, cho phép client tự chọn thời hạn session 12h/24h cũng là quyết định phía client, không do server kiểm soát.

**Kịch bản khai thác:** Nhân viên (hoặc kẻ có mật khẩu bị lộ) đăng nhập với `shift=forever`. Session được ký với shift lạ. Từ đó mọi request làm `_max_age` ném KeyError và đi vào nhánh fallback. Cookie đó dùng được vô thời hạn. Admin khóa tài khoản hoặc tăng session_version thì cookie vẫn hoạt động. Một máy trạm dùng chung hoặc cookie bị đánh cắp sẽ cho truy cập vĩnh viễn vào dữ liệu bệnh nhân.

**Đề xuất sửa:** Trong medicare/auth/router.py (login) hoặc start_session, kiểm tra shift theo allowlist SHIFT_MAX_AGE: giá trị lạ thì dùng DEFAULT_SHIFT hoặc trả 400. Trong get_current_user (medicare/common/auth.py), bỏ nhánh fallback fail-open. Khi _session_user lỗi thì fail-closed: ghi log, request.session.clear() và raise LoginRequired (hoặc trả 500 qua CatchAllErrorsMiddleware). Không bao giờ bỏ qua kiểm tra iat, sv, is_active. Trong _max_age dùng SHIFT_MAX_AGE.get(..., None) để giá trị không rõ rơi về session_max_age mặc định. Cân nhắc để server quyết định thời hạn dài theo vai trò hoặc chính sách, thay vì để client tự chọn ca 24h.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 9</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app chỉ thêm CatchAllErrors, Session và Metrics middleware. Không có middleware hay cấu hình nào đặt X-Frame-Options hoặc CSP frame-ancestors (search_code không thấy trong app/). Trang chính có thể bị nhúng vào iframe để clickjacking. | Thêm một middleware bảo mật trong app/medicare/main.py (create_app). Middleware này đặt X-Frame-Options: DENY và CSP có frame-ancestors 'none' cho mọi response, kể cả lỗi và /static. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | App không đặt Content-Security-Policy ở đâu cả, nên response của POST /appointments cũng không có CSP. Đây là lớp phòng thủ chiều sâu chống XSS. | Thêm CSP chặt (default-src 'self'; frame-ancestors 'none'; object-src 'none') trong middleware security headers ở create_app (app/medicare/main.py). Kiểm tra template không dùng inline script. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Không có header X-Content-Type-Options trên mọi response, gồm cả GET /. | Thêm X-Content-Type-Options: nosniff trong middleware security headers ở create_app (app/medicare/main.py). |
| xác nhận | LOW | 10038 (zap) | `GET /login` | App không đặt X-Content-Type-Options: nosniff trên /login. Mức thực tế thấp vì đây là header hardening. | Trong middleware security headers ở create_app (app/medicare/main.py), đặt X-Content-Type-Options: nosniff cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 60.0 s · 7 lần gọi LLM · 26 lần gọi công cụ · 126642 token vào / 10299 token ra · ≈ $0.3563 · chạm giới hạn: không</sub>
