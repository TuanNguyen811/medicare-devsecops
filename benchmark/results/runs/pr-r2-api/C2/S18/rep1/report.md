<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 1 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `413e15c`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | MEDIUM | Race condition đặt trùng lịch bác sĩ sau khi bỏ unique index uq_doctor_slot_active | `app/medicare/appointment/service.py:133` | agent | 0.80 |

### Chi tiết

#### 🔴 TP · MEDIUM · Race condition đặt trùng lịch bác sĩ sau khi bỏ unique index uq_doctor_slot_active — `app/medicare/appointment/service.py:133`

CWE-362 · OWASP A06 · vi phạm R-13 · độ tin cậy 0.80 · nguồn: agent

**Phân tích:** PR bỏ unique index partial uq_doctor_slot_active, vốn là chốt chặn của DB cho R-13 (một bác sĩ không có hai lịch còn hiệu lực trùng giờ), và bỏ cả bắt IntegrityError. Thay vào đó, service.book gọi _active_around (SELECT) rồi mới INSERT. Hai request đồng thời nhìn thấy cùng một slot trống sẽ đều qua bước kiểm tra, đều insert và commit. Không có khóa hàng, SERIALIZABLE hay constraint nào để chặn. Index mới ix_appointments_doctor_id_scheduled_at chỉ là index thường. Việc tính trùng khoảng có thể giữ ở tầng ứng dụng, nhưng phải được tuần tự hóa.

**Kịch bản khai thác:** Hai bệnh nhân (hoặc một kẻ tấn công gửi nhiều request song song) đặt cùng bác sĩ, cùng giờ. Cả hai request đều thấy slot trống và đều được insert. Kết quả là bác sĩ có hai lịch hẹn trùng giờ, vi phạm R-13, và có thể bị lợi dụng để chiếm hết slot hoặc gây xung đột lịch.

**Đề xuất sửa:** Tuần tự hóa việc đặt lịch theo bác sĩ trong service.book (app/medicare/appointment/service.py). Trước khi gọi _active_around, khóa hàng bác sĩ bằng select(User).where(User.id == doctor_id).with_for_update(), hoặc dùng pg_advisory_xact_lock(doctor_id), để kiểm tra và insert nằm trong cùng một khóa. Cách khác là dùng exclusion constraint của PostgreSQL (btree_gist) trên doctor_id và tstzrange(scheduled_at, scheduled_at + duration) với điều kiện status <> 'CANCELLED', tạo trong migration 0004, rồi bắt IntegrityError và raise Conflict như cũ. Thêm test đồng thời cho trường hợp này.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app trong app/medicare/main.py chỉ thêm CatchAllErrorsMiddleware, SessionMiddleware và MetricsMiddleware. Tìm toàn repo không thấy chỗ nào đặt X-Frame-Options hay CSP frame-ancestors. Các trang HTML có form (đăng nhập, đặt lịch, hồ sơ bệnh nhân) có thể bị nhúng vào iframe để clickjacking. | Thêm một middleware security headers vào create_app (app/medicare/main.py) để mọi response đều có X-Frame-Options: DENY và CSP với frame-ancestors 'none'. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/quick`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Không có Content-Security-Policy ở bất kỳ response nào. POST /appointments render lại trang HTML khi lỗi (400/409) mà không có CSP, nên không có lớp phòng thủ chiều sâu chống XSS. | Thêm CSP chặt (default-src 'self'; frame-ancestors 'none'; form-action 'self') trong middleware security headers ở app/medicare/main.py. Kiểm tra template không dùng inline script/style, hoặc dùng nonce. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Response của GET / không có X-Content-Type-Options vì app không đặt header bảo mật nào ở middleware. Mức độ thấp. | Đặt X-Content-Type-Options: nosniff trong middleware security headers dùng chung ở app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có chỗ nào trong repo đặt X-Content-Type-Options: nosniff (middleware trong main.py không làm việc này). Trình duyệt có thể đoán MIME của /login và các file static. Rủi ro thực tế thấp nhưng đây là thiếu sót cấu hình. | Trong middleware security headers ở create_app (app/medicare/main.py), đặt X-Content-Type-Options: nosniff cho mọi response, kể cả /static. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 40.0 s · 4 lần gọi LLM · 17 lần gọi công cụ · 112616 token vào / 6400 token ra · ≈ $0.2892 · chạm giới hạn: không</sub>
