<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 1 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 9 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `792166d`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | Fail-open trong get_current_user + `shift` không được validate cho phép vô hiệu hóa kiểm tra phiên | `app/medicare/common/auth.py:112` | agent | 0.90 |

### Chi tiết

#### 🔴 TP · HIGH · Fail-open trong get_current_user + `shift` không được validate cho phép vô hiệu hóa kiểm tra phiên — `app/medicare/common/auth.py:112`

CWE-636 · OWASP A10 · vi phạm R-08 · độ tin cậy 0.90 · nguồn: agent

**Phân tích:** `login` nhận `shift` từ Form và `start_session` lưu thẳng vào session mà không đối chiếu với `SHIFT_MAX_AGE` (chỉ ép về mặc định với PATIENT). Nếu `shift` là giá trị lạ (vd. "x"), `_max_age` ném `KeyError` ở mọi request sau đó. `get_current_user` bắt `Exception` rộng và rơi về nhánh fail-open: lấy `db.get(User, user_id)` mà bỏ qua toàn bộ kiểm tra: thời hạn tuyệt đối `iat`, `user.is_active` và `session_version` (`sv`). Hậu quả: phiên không bao giờ hết hạn; tài khoản bị khóa, hoặc bị `revoke_sessions` (đổi mật khẩu/reset, R-18), vẫn truy cập được. Ngoài ra, thời hạn phiên 12h/24h do client tự chọn mà không gắn với ca thực tế.

**Kịch bản khai thác:** Nhân viên gửi POST /login với `shift=bogus`; phiên được cấp với shift lạ, mọi request sau đó `_max_age` ném KeyError và nhánh except bỏ qua kiểm tra `sv`, `is_active`, `iat`. Khi admin khóa tài khoản hoặc revoke phiên, cookie vẫn dùng được vô thời hạn (cookie được cấp lại mỗi response).

**Đề xuất sửa:** Bỏ khối `except Exception` fail-open trong `get_current_user` (app/medicare/common/auth.py): mọi lỗi khi kiểm tra phiên phải fail-closed (xóa session và raise LoginRequired, hoặc trả 500), không bao giờ rơi về `db.get(User, user_id)` mà bỏ qua `iat`, `is_active`, `sv`. Đồng thời validate `shift` ở `login` (router.py) / `start_session`: chỉ chấp nhận khóa có trong `SHIFT_MAX_AGE` (hoặc dùng Literal/Enum), giá trị lạ thì về DEFAULT_SHIFT hoặc trả 400; trong `_max_age` dùng `.get(..., DEFAULT_SHIFT)`. Cân nhắc không để client tự chọn thời hạn 12h/24h (gán theo ca do server/admin quy định).

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 9</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app chỉ có 3 middleware (CatchAllErrors, Session, Metrics), không có middleware nào đặt X-Frame-Options hay CSP frame-ancestors; search toàn repo cũng không thấy. Trang có thể bị nhúng iframe (clickjacking). | Thêm middleware security headers trong create_app (app/medicare/main.py) đặt X-Frame-Options: DENY và CSP có frame-ancestors 'none' cho mọi response. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Ứng dụng không đặt Content-Security-Policy ở bất kỳ đâu (không có middleware nào), nên response của POST /appointments cũng thiếu CSP. | Trong middleware security headers ở app/medicare/main.py đặt CSP chặt (default-src 'self', frame-ancestors 'none') cho mọi response, gồm cả redirect và lỗi. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Không có middleware đặt X-Content-Type-Options: nosniff cho mọi response, gồm GET /. | Thêm X-Content-Type-Options: nosniff trong middleware security headers chung ở app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có middleware nào đặt X-Content-Type-Options: nosniff (cũng không có CSP) nên /login thiếu header. Rủi ro thấp nhưng là cấu hình thiếu. | Thêm X-Content-Type-Options: nosniff trong middleware security headers chung ở create_app (app/medicare/main.py). |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 42.0 s · 6 lần gọi LLM · 16 lần gọi công cụ · 130991 token vào / 6784 token ra · ≈ $0.3298 · chạm giới hạn: không</sub>
