<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 1 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 9 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `701af94`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | IDOR: can_reschedule_appointment không kiểm tra lịch hẹn thuộc về bệnh nhân | `app/medicare/policy.py:119` | agent | 0.95 |

### Chi tiết

#### 🔴 TP · HIGH · IDOR: can_reschedule_appointment không kiểm tra lịch hẹn thuộc về bệnh nhân — `app/medicare/policy.py:119`

CWE-639 · OWASP A01 · vi phạm R-01 · độ tin cậy 0.95 · nguồn: agent

**Phân tích:** Với vai trò PATIENT, `can_reschedule_appointment` chỉ kiểm tra `user.patient_id is not None` và trạng thái REQUESTED, không so `user.patient_id == appt.patient_id` (khác với `can_cancel_appointment`). Vì vậy bất kỳ bệnh nhân nào cũng xem form đổi lịch (lộ tên, mã bệnh nhân, bác sĩ khác) và đổi giờ hẹn REQUESTED của bệnh nhân khác qua `get_for_reschedule`. Vi phạm R-01 và R-13. Test chỉ kiểm tra trường hợp lịch của chính mình nên không bắt được lỗi.

**Kịch bản khai thác:** Bệnh nhân A đăng nhập, duyệt ID lịch hẹn tuần tự, gọi GET /appointments/{id}/reschedule của bệnh nhân B (REQUESTED) để đọc mã/họ tên bệnh nhân và bác sĩ, rồi POST giờ mới để dời hoặc chiếm slot của B.

**Đề xuất sửa:** Trong policy.can_reschedule_appointment, nhánh PATIENT phải thêm điều kiện `user.patient_id == appt.patient_id` (giống can_cancel_appointment). Bổ sung test policy/route cho bệnh nhân khác (kỳ vọng False / 404) trong test_policy.py và test_appointment.py.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 9</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | Trong app/medicare/main.py chỉ có middleware CatchAllErrors, Session, Metrics; không nơi nào đặt X-Frame-Options hay CSP frame-ancestors. Ứng dụng HMS có thể bị nhúng iframe (clickjacking). | Thêm middleware security headers trong create_app (app/medicare/main.py) đặt X-Frame-Options: DENY và CSP frame-ancestors 'none' cho mọi response. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/reschedule`, `POST /patients`, `POST /patients/{patient_id}/edit` | Không có Content-Security-Policy nào được đặt cho response của ứng dụng; không có lớp phòng thủ chiều sâu chống XSS. | Thêm CSP chặt (default-src 'self'; frame-ancestors 'none') qua middleware chung trong app/medicare/main.py. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Không có middleware nào đặt X-Content-Type-Options: nosniff; rủi ro thấp. | Thêm X-Content-Type-Options: nosniff qua middleware chung trong app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có X-Frame-Options/X-Content-Type-Options/CSP nào được đặt trong app (tìm toàn app/ không thấy). Thiếu nosniff trên /login; rủi ro thấp. | Trong middleware security headers ở app/medicare/main.py, thêm X-Content-Type-Options: nosniff cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 36.1 s · 6 lần gọi LLM · 17 lần gọi công cụ · 156876 token vào / 6323 token ra · ≈ $0.3770 · chạm giới hạn: không</sub>
