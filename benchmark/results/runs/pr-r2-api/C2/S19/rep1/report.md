<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 1 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 9 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `7eff2bd`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | IDOR: y tá xem danh sách bệnh nhân của khoa khác qua department_id | `app/medicare/patient/router.py:100` | agent | 0.90 |

### Chi tiết

#### 🔴 TP · HIGH · IDOR: y tá xem danh sách bệnh nhân của khoa khác qua department_id — `app/medicare/patient/router.py:100`

CWE-639 · OWASP A01 · vi phạm R-01 · độ tin cậy 0.90 · nguồn: agent

**Phân tích:** Route /ward/patients nhận department_id từ query và dùng trực tiếp (department_id or user.department_id) mà không kiểm tra khoa đó có phải khoa của y tá không và không dùng policy.can_view_patient. Theo ma trận phân quyền, y tá chỉ xem bệnh nhân cùng khoa (policy._same_department). Y tá có thể liệt kê tới 200 bệnh nhân của bất kỳ khoa nào (tên, ngày sinh, giới tính, CCCD/BHYT che, bác sĩ phụ trách, ngày khám gần nhất - dữ liệu lâm sàng). Form còn liệt kê mọi khoa trong dropdown (list_departments). Test chỉ kiểm tra khoa mặc định nên không phát hiện.

**Kịch bản khai thác:** Y tá khoa Nội gọi GET /ward/patients?department_id=2 (khoa Ngoại) và nhận danh sách bệnh nhân khoa Ngoại cùng ngày khám gần nhất, vượt phạm vi 'cùng khoa'. Có thể duyệt lần lượt các id khoa để thu thập toàn bộ bệnh nhân bệnh viện.

**Đề xuất sửa:** Trong ward_patients (app/medicare/patient/router.py), bỏ tham số department_id hoặc buộc nó phải bằng user.department_id (nếu khác thì trả NotFound/404 theo R-15). Nếu cần giữ lọc, lọc kết quả của service.ward_patients bằng policy.can_view_patient(user, p) cho từng bệnh nhân. Chỉ liệt kê khoa của y tá trong dropdown (list_departments), và thêm test y tá gọi với department_id khoa khác phải bị từ chối/không thấy dữ liệu.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 9</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app chỉ có CatchAllErrors, Session, Metrics middleware; không có middleware nào đặt X-Frame-Options hay CSP frame-ancestors, nên trang có thể bị nhúng vào iframe (clickjacking). | Thêm một middleware security headers trong app/medicare/main.py (create_app) đặt X-Frame-Options: DENY và CSP có frame-ancestors 'none' cho mọi response. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Không có Content-Security-Policy ở bất kỳ response nào (không có middleware đặt header), mất lớp phòng thủ chống XSS. | Trong middleware security headers ở app/medicare/main.py, đặt Content-Security-Policy chặt (default-src 'self', frame-ancestors 'none') cho mọi response, gồm cả response POST. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | GET / thiếu X-Content-Type-Options do không có middleware đặt header. | Thêm X-Content-Type-Options: nosniff qua middleware security headers chung trong app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có middleware đặt X-Content-Type-Options: nosniff; /login thiếu header. Rủi ro thấp nhưng là cấu hình thiếu thật. | Trong middleware security headers ở app/medicare/main.py, thêm X-Content-Type-Options: nosniff cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 35.5 s · 5 lần gọi LLM · 17 lần gọi công cụ · 110018 token vào / 5893 token ra · ≈ $0.2790 · chạm giới hạn: không</sub>
