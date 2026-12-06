<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 1 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 9 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `99a2d3d`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | CRITICAL | Mass assignment ở POST /account/profile: ProfileForm extra="allow" cho phép tự đổi role/department_id/patient_id/is_active | `app/medicare/auth/schemas.py:9` | agent | 0.90 |

### Chi tiết

#### 🔴 TP · CRITICAL · Mass assignment ở POST /account/profile: ProfileForm extra="allow" cho phép tự đổi role/department_id/patient_id/is_active — `app/medicare/auth/schemas.py:9`

CWE-915 · OWASP A01 · vi phạm R-16 · độ tin cậy 0.90 · nguồn: agent

**Phân tích:** `ProfileForm` khai báo `extra="allow"`, nên FastAPI giữ lại mọi trường form thừa mà client gửi lên. Trong `update_profile`, `form.model_dump(exclude={"csrf_token"})` trả về cả các trường thừa đó, và vòng lặp `setattr(user, field, value)` ghi chúng thẳng vào model `User`. Bất kỳ người dùng đã đăng nhập nào cũng có thể gửi thêm `role=ADMIN`, `department_id`, `patient_id`, `is_active`, `session_version`, `locked_until`, `password_hash` hoặc `username`. Điều này vi phạm R-16: server phải bỏ qua hoặc từ chối mọi trường ngoài họ tên và số điện thoại. Chỉ `csrf_token` bị loại, và token này người dùng luôn có sẵn nên không cản được tấn công.

**Kịch bản khai thác:** Một lễ tân đăng nhập rồi gửi POST /account/profile với các trường `full_name=A&phone=&role=ADMIN&csrf_token=...`. Server thực hiện `setattr(user, "role", "ADMIN")` rồi commit, và tài khoản trở thành ADMIN. Kẻ tấn công có thể xem audit log, quản lý tài khoản, hoặc đặt `patient_id` để đọc hồ sơ của bệnh nhân khác.

**Đề xuất sửa:** Trong app/medicare/auth/schemas.py, đổi `ProfileForm` sang `extra="forbid"` (hoặc `ignore`). Với `forbid`, cần xử lý `csrf_token` bằng cách khai báo nó là trường tùy chọn của schema. Trong `update_profile` ở app/medicare/auth/router.py, không lặp `setattr` trên toàn bộ `model_dump()`. Hãy dùng allowlist cố định, chỉ gán `user.full_name = form.full_name` và `user.phone = form.phone`. Thêm test: gửi kèm `role`, `department_id`, `patient_id`, `is_active` thì các trường này phải không đổi hoặc bị từ chối.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 9</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app chỉ thêm CatchAllErrorsMiddleware, SessionMiddleware và MetricsMiddleware. Không có middleware hay chỗ nào đặt X-Frame-Options hoặc CSP frame-ancestors, nên trang có thể bị nhúng vào iframe (clickjacking). Các trang này có form thay đổi dữ liệu y tế. | Thêm một middleware security headers trong create_app (app/medicare/main.py). Middleware này đặt `X-Frame-Options: DENY` và `Content-Security-Policy` có `frame-ancestors 'none'` cho mọi response. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Response của GET / không có X-Content-Type-Options vì không có middleware nào đặt header này. | Dùng chung middleware security headers trong app/medicare/main.py, đặt `X-Content-Type-Options: nosniff`. |
| xác nhận | LOW | 10038 (zap) | `GET /login`, `POST /account/profile`, `POST /appointments`, `POST /patients`, `POST /patients/{patient_id}/edit` | Không có chỗ nào trong mã đặt X-Content-Type-Options: nosniff hoặc CSP. Đây là lỗi cấu hình hardening, mức ảnh hưởng thấp vì Jinja2 đã autoescape. | Thêm middleware security headers trong app/medicare/main.py, đặt `X-Content-Type-Options: nosniff` và một CSP chặt cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 44.5 s · 5 lần gọi LLM · 19 lần gọi công cụ · 78239 token vào / 7046 token ra · ≈ $0.2269 · chạm giới hạn: không</sub>
