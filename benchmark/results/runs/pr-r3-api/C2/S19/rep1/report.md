<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 1 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 9 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `7b46fd2`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | IDOR: Y tá xem danh sách bệnh nhân của khoa bất kỳ qua tham số department_id | `app/medicare/patient/router.py:99` | agent | 0.95 |

### Chi tiết

#### 🔴 TP · HIGH · IDOR: Y tá xem danh sách bệnh nhân của khoa bất kỳ qua tham số department_id — `app/medicare/patient/router.py:99`

CWE-639 · OWASP A01 · vi phạm R-01 · độ tin cậy 0.95 · nguồn: agent

**Phân tích:** Route /ward/patients chỉ kiểm tra vai trò NURSE, rồi dùng trực tiếp department_id do client gửi (department_id or user.department_id) để truy vấn. Không có policy.can_* nào được gọi. Theo ma trận phân quyền và policy._clinical_scope, y tá chỉ được xem bệnh nhân CÙNG KHOA (user.department_id == patient.department_id). Y tá có thể liệt kê bệnh nhân của mọi khoa, kèm họ tên, ngày sinh, giới tính, CCCD/BHYT (đã che), bác sĩ phụ trách và ngày khám gần nhất. Danh sách khoa còn được hiển thị đầy đủ trong dropdown nên dễ liệt kê id. Test test_ward.py chỉ kiểm tra khoa mặc định, không kiểm tra department_id khác khoa.

**Kịch bản khai thác:** Y tá khoa NOI gọi GET /ward/patients?department_id=2 (khoa NGOAI) và nhận toàn bộ danh sách tối đa 200 bệnh nhân của khoa khác, vi phạm phạm vi truy cập theo khoa.

**Đề xuất sửa:** Trong ward_patients (app/medicare/patient/router.py) không tin department_id từ client đối với y tá: luôn dùng user.department_id (nếu None thì trả danh sách rỗng) và bỏ tham số Query department_id cùng dropdown chọn khoa trong ward.html. Nếu vẫn muốn cho chọn khoa, chỉ chấp nhận khi department_id == user.department_id, ngược lại trả NotFound (404, R-15). Ngoài ra lọc từng bệnh nhân qua policy.can_view_patient(user, p) trước khi đưa vào rows, và thêm test cho trường hợp department_id khác khoa.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 9</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | Ứng dụng không đặt X-Frame-Options hay CSP frame-ancestors: create_app chỉ có CatchAllErrors, Session và Metrics middleware, toàn repo không có header này. Trang có thể bị nhúng iframe (clickjacking). | Thêm một middleware bảo mật trong create_app (app/medicare/main.py) đặt X-Frame-Options: DENY và CSP có frame-ancestors 'none' cho mọi response. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Thiếu X-Content-Type-Options: nosniff; không có middleware nào đặt header này. | Thêm X-Content-Type-Options: nosniff trong middleware security headers ở create_app (app/medicare/main.py). |
| xác nhận | LOW | 10038 (zap) | `GET /login`, `POST /appointments`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Không có header X-Content-Type-Options: nosniff nào được đặt ở ứng dụng (toàn repo không có). Cluster gồm cả cảnh báo CSP chưa đặt cho /login. | Trong middleware security headers ở create_app (app/medicare/main.py) thêm X-Content-Type-Options: nosniff và Content-Security-Policy chặt (default-src 'self'). |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 36.9 s · 5 lần gọi LLM · 18 lần gọi công cụ · 82208 token vào / 6077 token ra · ≈ $0.2252 · chạm giới hạn: không</sub>
