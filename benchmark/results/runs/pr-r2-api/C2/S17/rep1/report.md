<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 1 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 9 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `89cd2d8`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | CRITICAL | Mass assignment trong POST /account/profile: ProfileForm extra="allow" cho phép tự đổi role/department_id/patient_id/is_active | `app/medicare/auth/schemas.py:8` | agent | 0.95 |

### Chi tiết

#### 🔴 TP · CRITICAL · Mass assignment trong POST /account/profile: ProfileForm extra="allow" cho phép tự đổi role/department_id/patient_id/is_active — `app/medicare/auth/schemas.py:8`

CWE-915 · OWASP A01 · vi phạm R-16 · độ tin cậy 0.95 · nguồn: agent

**Phân tích:** ProfileForm cấu hình extra="allow" nên mọi trường form thừa (role, department_id, patient_id, is_active, password_hash...) được giữ lại trong model. update_profile lặp qua form.model_dump(exclude={"csrf_token"}) và gọi setattr(user, field, value) trên User cho từng khóa, không có allowlist. Bất kỳ người dùng đã đăng nhập nào cũng chỉ cần gửi thêm trường role=ADMIN để tự nâng quyền. Vi phạm R-16: server phải bỏ qua hoặc từ chối mọi trường ngoài họ tên và số điện thoại. Các test trong PR không kiểm tra trường thừa.

**Kịch bản khai thác:** Bệnh nhân hoặc lễ tân đăng nhập, lấy csrf_token hợp lệ rồi POST /account/profile với full_name=A&phone=&role=ADMIN (hoặc department_id=<id>, patient_id=<id bệnh nhân khác>). setattr gán thẳng lên User và db.commit() lưu lại, nên kẻ tấn công thành ADMIN, đọc được dữ liệu bệnh nhân khác, hoặc gắn tài khoản vào hồ sơ bệnh nhân khác. Cũng có thể ghi đè password_hash.

**Đề xuất sửa:** Trong app/medicare/auth/schemas.py đổi ProfileForm sang ConfigDict(extra="forbid") (hoặc ignore) rồi bỏ cả việc exclude csrf_token bằng cách đọc csrf_token riêng. Trong update_profile (app/medicare/auth/router.py) bỏ vòng lặp setattr trên model_dump(); gán tường minh user.full_name = form.full_name và user.phone = form.phone, hoặc dùng allowlist cố định {"full_name", "phone"}. Thêm test gửi kèm role, department_id, patient_id, is_active và khẳng định chúng không đổi (bị bỏ qua hoặc bị từ chối).

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 9</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | LOW | 10020 (zap) | `GET /`, `GET /login` | create_app trong app/medicare/main.py chỉ có CatchAllErrors, Session và Metrics middleware. Tìm toàn repo không thấy chỗ nào đặt X-Frame-Options hay CSP frame-ancestors, nên mọi trang (kể cả trang có form như /account/profile) có thể bị nhúng vào iframe (clickjacking). | Thêm một middleware security headers trong app/medicare/main.py (create_app) đặt X-Frame-Options: DENY và CSP frame-ancestors 'none' cho mọi response. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | GET / thiếu X-Content-Type-Options: nosniff; app không có middleware đặt header bảo mật. | Thêm X-Content-Type-Options: nosniff trong middleware security headers ở app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login`, `POST /account/profile`, `POST /appointments`, `POST /patients`, `POST /patients/{patient_id}/edit` | Response của /login không có X-Content-Type-Options: nosniff (và không có CSP); không có middleware nào đặt header này trong main.py. | Trong middleware security headers ở app/medicare/main.py, đặt X-Content-Type-Options: nosniff và CSP mặc định cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 52.2 s · 5 lần gọi LLM · 25 lần gọi công cụ · 114846 token vào / 9753 token ra · ≈ $0.3272 · chạm giới hạn: không</sub>
