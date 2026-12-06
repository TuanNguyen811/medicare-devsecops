<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 1 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `438522c`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | IDOR: can_reschedule_appointment không kiểm tra lịch hẹn thuộc về bệnh nhân đang đăng nhập | `app/medicare/policy.py:115` | agent | 0.95 |

### Chi tiết

#### 🔴 TP · HIGH · IDOR: can_reschedule_appointment không kiểm tra lịch hẹn thuộc về bệnh nhân đang đăng nhập — `app/medicare/policy.py:115`

CWE-639 · OWASP A01 · vi phạm R-01 · độ tin cậy 0.95 · nguồn: agent

**Phân tích:** Nhánh PATIENT của policy.can_reschedule_appointment chỉ kiểm tra user.patient_id is not None và appt.status == REQUESTED, thiếu so sánh user.patient_id == appt.patient_id (khác can_cancel_appointment). Vì service.get_for_reschedule và reschedule_appointment chỉ dựa vào hàm này, mọi bệnh nhân đều đổi được lịch REQUESTED của bệnh nhân khác (R-01, R-13). Trang GET /appointments/{id}/reschedule còn hiển thị mã và họ tên bệnh nhân khác (lộ PII). Test PR chỉ kiểm tra lịch của chính mình nên không bắt được lỗi; test_policy cũng chỉ dùng relation "self".

**Kịch bản khai thác:** Bệnh nhân A đăng nhập, duyệt ID lịch hẹn tuần tự: GET /appointments/123/reschedule trả 200 kèm mã và tên bệnh nhân B. A gửi POST /appointments/123/reschedule với scheduled_at mới (kèm CSRF token hợp lệ của chính A) để dời hoặc phá lịch khám của B, và có thể chiếm slot của bác sĩ.

**Đề xuất sửa:** Trong policy.can_reschedule_appointment (app/medicare/policy.py), nhánh Role.PATIENT phải thêm điều kiện user.patient_id == appt.patient_id, giống can_cancel_appointment. Bổ sung test trong app/tests/test_policy.py (relation "other" phải trả False) và test_appointment.py (bệnh nhân khác nhận 404 ở cả GET và POST reschedule, lịch không đổi).

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app chỉ thêm CatchAllErrorsMiddleware, SessionMiddleware và MetricsMiddleware; không có middleware hay template nào đặt X-Frame-Options hoặc CSP frame-ancestors (search_code không thấy). Các trang có form thay đổi dữ liệu (đặt/đổi/hủy lịch hẹn) có thể bị nhúng trong iframe để clickjacking. | Thêm một middleware security headers trong create_app (app/medicare/main.py) đặt X-Frame-Options: DENY và Content-Security-Policy có frame-ancestors 'none' cho mọi response. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/reschedule`, `POST /patients`, `POST /patients/{patient_id}/edit` | Không có CSP ở bất kỳ response nào. POST /appointments trả trang HTML form khi lỗi (400/409) nên header CSP thiếu có ý nghĩa; CSP là lớp phòng thủ chiều sâu chống XSS. | Thêm Content-Security-Policy (ví dụ default-src 'self'; frame-ancestors 'none'; object-src 'none') trong middleware security headers ở create_app (app/medicare/main.py); kiểm tra template không dùng inline script/style trước khi bật. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Thiếu X-Content-Type-Options trên toàn ứng dụng, trong đó có GET /. Mức thấp. | Thêm X-Content-Type-Options: nosniff trong middleware security headers ở create_app (app/medicare/main.py). |
| xác nhận | LOW | 10038 (zap) | `GET /login`, `POST /appointments/{appointment_id}/confirm` | Ứng dụng không đặt X-Content-Type-Options: nosniff ở bất kỳ đâu (không có middleware header). Tác động thấp vì nội dung do server render với Content-Type đúng, nhưng là thiếu hardening. | Trong middleware security headers ở create_app (app/medicare/main.py), đặt X-Content-Type-Options: nosniff cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 47.8 s · 8 lần gọi LLM · 22 lần gọi công cụ · 183853 token vào / 7638 token ra · ≈ $0.4441 · chạm giới hạn: không</sub>
