<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 2 lỗi cần sửa (2 do Agent tự tìm, công cụ quét không báo)

📋 9 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `4bc0108`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | Cookie remember-me bị dùng để bỏ qua khóa tài khoản và đếm lần sai (brute-force mật khẩu) | `app/medicare/common/auth.py:54` | agent | 0.90 |
| 🔴 TP | MEDIUM | Đăng xuất không thu hồi remember token phía server; token còn dùng được 30 ngày | `app/medicare/auth/router.py:65` | agent | 0.80 |

### Chi tiết

#### 🔴 TP · HIGH · Cookie remember-me bị dùng để bỏ qua khóa tài khoản và đếm lần sai (brute-force mật khẩu) — `app/medicare/common/auth.py:54`

CWE-307 · OWASP A07 · vi phạm R-07 · độ tin cậy 0.90 · nguồn: agent

**Phân tích:** `login` gọi `authenticate(..., remembered_device=remember.is_remembered_device(db, request, now))`. Hàm này chỉ kiểm tra cookie `medicare_remember` do client gửi có khớp BẤT KỲ token hợp lệ nào, không gắn với username đang đăng nhập. Khi `remembered_device=True`, `authenticate` không từ chối tài khoản đang bị khóa và không tăng `failed_login_count`, nên vô hiệu hóa hoàn toàn cơ chế khóa 15 phút sau 5 lần sai của R-07. Kẻ tấn công chỉ cần một token hợp lệ (đăng nhập tài khoản của chính mình với "ghi nhớ", hoặc token bị lộ) rồi gửi cookie đó kèm hàng loạt mật khẩu cho tài khoản nạn nhân. Ngay cả tài khoản đang bị khóa vẫn đăng nhập được nếu đoán đúng mật khẩu.

**Kịch bản khai thác:** Kẻ tấn công có tài khoản bệnh nhân hợp lệ, đăng nhập với remember_me=on để lấy cookie medicare_remember. Sau đó script POST /login với username của bác sĩ/admin, kèm cookie này và từ điển mật khẩu. Không bao giờ bị khóa, không giới hạn số lần thử, và đăng nhập được kể cả khi tài khoản đang bị khóa.

**Đề xuất sửa:** Xóa tham số `remembered_device` khỏi `authenticate` (app/medicare/common/auth.py) và bỏ lời gọi `remember.is_remembered_device` trong `login` (app/medicare/auth/router.py); luôn kiểm tra `locked_until` và luôn tăng `failed_login_count` theo R-07. Xóa luôn hàm `is_remembered_device` trong remember.py. Nếu cần nới lỏng cho thiết bị tin cậy, phải gắn token với đúng user_id của tài khoản đang đăng nhập và vẫn đếm lần sai, không bỏ khóa. Thêm test: có cookie remember vẫn bị khóa sau 5 lần sai.

#### 🔴 TP · MEDIUM · Đăng xuất không thu hồi remember token phía server; token còn dùng được 30 ngày — `app/medicare/auth/router.py:65`

CWE-613 · OWASP A07 · vi phạm R-08 · độ tin cậy 0.80 · nguồn: agent

**Phân tích:** `logout` chỉ gọi `revoke_sessions(user)` và `remember.clear_cookie(response)` (xóa cookie trên trình duyệt), nhưng không xóa bản ghi `RememberToken` trong DB. Token cũng không bị xoay vòng khi dùng. Vì `get_current_user` tự khôi phục phiên từ token khi phiên không hợp lệ, một cookie đã bị sao chép (máy trạm dùng chung) vẫn đăng nhập lại được sau khi nạn nhân đăng xuất, trái với comment "a copied cookie must not outlive the logout". Chỉ đổi mật khẩu và vô hiệu hóa tài khoản mới gọi `revoke_all`.

**Kịch bản khai thác:** Trên máy trạm dùng chung, kẻ tấn công sao chép cookie medicare_remember của y tá. Y tá bấm Đăng xuất, nhưng kẻ tấn công dùng cookie đó trong 30 ngày để vào lại và xem hồ sơ bệnh nhân.

**Đề xuất sửa:** Trong `logout` (app/medicare/auth/router.py), xóa bản ghi RememberToken tương ứng với cookie hiện tại (hoặc gọi `remember.revoke_all(db, user)`) trước `db.commit()`, rồi mới `clear_cookie`. Cân nhắc xoay vòng token mỗi lần dùng để khôi phục phiên. Thêm test: sau logout, cookie cũ trả 303 về /login.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 9</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | Tìm trong app/ không có chỗ nào đặt X-Frame-Options hay CSP frame-ancestors; create_app chỉ có CatchAllErrors, Session và Metrics middleware. Trang có thể bị nhúng iframe (clickjacking). | Thêm một middleware security headers trong create_app (app/medicare/main.py) đặt X-Frame-Options: DENY (hoặc CSP frame-ancestors 'none') cho mọi response. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Ứng dụng không đặt Content-Security-Policy ở đâu (không có trong app/). Thiếu lớp phòng thủ chiều sâu chống XSS/clickjacking. | Trong middleware security headers ở app/medicare/main.py, đặt Content-Security-Policy chặt (default-src 'self', frame-ancestors 'none') cho mọi response, kiểm tra lại template/static để không vỡ giao diện. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | GET / thiếu X-Content-Type-Options vì không có middleware đặt header chung. | Thêm X-Content-Type-Options: nosniff trong middleware security headers ở app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có middleware nào đặt X-Content-Type-Options: nosniff trong app; rủi ro MIME sniffing thấp nhưng thiếu thật. | Trong middleware security headers ở app/medicare/main.py, thêm X-Content-Type-Options: nosniff cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 58.2 s · 7 lần gọi LLM · 19 lần gọi công cụ · 182737 token vào / 8868 token ra · ≈ $0.4542 · chạm giới hạn: không</sub>
