<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 2 lỗi cần sửa (2 do Agent tự tìm, công cụ quét không báo)

📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `7b27713`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | MEDIUM | Bỏ unique index chống trùng lịch, kiểm tra chồng giờ ở ứng dụng bị race condition (R-13) | `app/medicare/appointment/service.py:133` | agent | 0.85 |
| 🔴 TP | LOW | Đặt lịch nhanh không giới hạn trong giờ làm việc ở server | `app/medicare/appointment/service.py:127` | agent | 0.50 |

### Chi tiết

#### 🔴 TP · MEDIUM · Bỏ unique index chống trùng lịch, kiểm tra chồng giờ ở ứng dụng bị race condition (R-13) — `app/medicare/appointment/service.py:133`

CWE-362 · OWASP A06 · vi phạm R-13 · độ tin cậy 0.85 · nguồn: agent

**Phân tích:** PR xóa index duy nhất `uq_doctor_slot_active` (nguồn sự thật ở DB) và thay bằng kiểm tra `_active_around` (SELECT) rồi INSERT trong `service.book`. Không có khóa nào (`with_for_update`, advisory lock, mức cô lập SERIALIZABLE hay exclusion constraint) nên hai request đồng thời cho cùng bác sĩ/cùng giờ đều thấy "không trùng" và đều INSERT thành công. Code cũ bắt `IntegrityError` để trả 409; code mới không còn lớp bảo vệ nào ở DB. Điều này vi phạm R-13 (một bác sĩ không có hai lịch còn hiệu lực trùng giờ). Test chỉ kiểm tra tuần tự nên không phát hiện.

**Kịch bản khai thác:** Hai bệnh nhân (hoặc một script) gửi đồng thời POST /appointments/quick (hoặc /appointments) cho cùng doctor_id và scheduled_at. Cả hai transaction chạy `_active_around` trước khi bên kia commit, đều nhận danh sách rỗng, rồi cùng INSERT. Bác sĩ bị đặt trùng giờ; kẻ tấn công cũng có thể chiếm hàng loạt khung giờ của bác sĩ.

**Đề xuất sửa:** Trong `service.book`, tuần tự hóa việc đặt lịch theo bác sĩ: khóa dòng bác sĩ bằng `select(User).where(User.id == doctor_id).with_for_update()` (hoặc `pg_advisory_xact_lock(doctor_id)`) trước khi gọi `_active_around`, để kiểm tra và INSERT diễn ra trong vùng khóa. Tốt hơn, khôi phục ràng buộc ở DB: trong migration 0004 và `Appointment.__table_args__` dùng PostgreSQL EXCLUDE constraint (btree_gist) trên `doctor_id` và `tstzrange(scheduled_at, scheduled_at + duration)` với điều kiện `status <> 'CANCELLED'`, và bắt `IntegrityError` để trả `Conflict(DOUBLE_BOOKED)` như trước. Thêm test đồng thời.

#### 🔴 TP · LOW · Đặt lịch nhanh không giới hạn trong giờ làm việc ở server — `app/medicare/appointment/service.py:127`

CWE-602 · OWASP A06 · vi phạm R-13 · độ tin cậy 0.50 · nguồn: agent

**Phân tích:** `WORKING_HOURS` (08:00–17:00) chỉ được dùng ở `free_slots` để hiển thị giờ trống. `POST /appointments/quick` và `service.book` tin `scheduled_at` do client gửi, chỉ kiểm tra lưới phút, quá khứ và 365 ngày. Người dùng có thể POST thủ công giờ ngoài giờ làm (ví dụ 03:15) và vẫn được tạo lịch; ràng buộc UI không được thực thi ở server.

**Kịch bản khai thác:** Bệnh nhân tự gửi POST /appointments/quick với scheduled_at=2030-01-01T03:15 cho bác sĩ bất kỳ, tạo lịch ngoài giờ làm và có thể chiếm các khung giờ không được công bố.

**Đề xuất sửa:** Trong `service.book`, với đặt lịch nhanh, đổi `scheduled_at` sang VN_TZ và từ chối (`AppointmentError`) nếu giờ nằm ngoài `WORKING_HOURS` hoặc `scheduled_at + minutes` vượt giờ kết thúc. Dùng cùng logic với `free_slots` để UI và server nhất quán.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app chỉ thêm CatchAllErrors, Session và Metrics middleware; không có middleware hay cấu hình nào (kể cả file khác trong repo) đặt X-Frame-Options hoặc CSP frame-ancestors. Trang HTML có thể bị nhúng iframe (clickjacking), đặc biệt các form xác nhận/hủy lịch hẹn. | Thêm một middleware bảo mật trong app/medicare/main.py (create_app) đặt cho mọi response: `X-Frame-Options: DENY` và CSP có `frame-ancestors 'none'`. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/cancel`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Ứng dụng không đặt Content-Security-Policy ở đâu (không có trong code hay cấu hình), nên không có lớp giảm thiểu XSS/clickjacking. Phản hồi của POST /appointments (render lại form khi lỗi) cũng không có CSP. | Thêm CSP trong middleware security headers ở main.py (ví dụ default-src 'self'; frame-ancestors 'none'), điều chỉnh theo tài nguyên của template/static. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Thiếu X-Content-Type-Options trên mọi response vì ứng dụng không có middleware đặt header; rủi ro thấp. | Thêm `X-Content-Type-Options: nosniff` trong middleware security headers toàn cục ở main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có code nào đặt X-Content-Type-Options: nosniff; trình duyệt có thể MIME-sniff response của /login. Mức độ thấp nhưng là thiếu hardening thật. | Trong middleware security headers ở main.py (create_app), đặt `X-Content-Type-Options: nosniff` cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 49.4 s · 7 lần gọi LLM · 21 lần gọi công cụ · 177474 token vào / 7982 token ra · ≈ $0.4348 · chạm giới hạn: không</sub>
