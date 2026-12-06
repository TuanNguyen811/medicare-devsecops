<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 1 lỗi cần sửa

📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `c2808c5`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text (semgrep) | `app/medicare/patient/service.py:80` | semgrep | 0.97 |

### Chi tiết

#### 🔴 TP · HIGH · python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text (semgrep) — `app/medicare/patient/service.py:80`

CWE-89 · OWASP A05 · vi phạm R-01 · độ tin cậy 0.97 · nguồn: semgrep

**Phân tích:** Tham số `area` lấy từ query string của `/patients/search` (router.advanced_search_page) không được kiểm tra phía server (maxlength ở HTML có thể bỏ qua), rồi được nối trực tiếp bằng f-string vào `text()` trong `service.advanced_search`. Dấu nháy đơn trong `area` thoát khỏi chuỗi ILIKE và chèn SQL tuỳ ý. Dù `_scope_filter` được áp trước đó, kẻ tấn công có thể dùng `OR`/`UNION` để vô hiệu hoá phạm vi (R-01) và đọc toàn bộ dữ liệu, gồm CCCD/BHYT. Route chỉ cần vai trò staff (kể cả y tá).

**Kịch bản khai thác:** Y tá đăng nhập gọi `/patients/search?area=' OR 1=1 --` hoặc dùng UNION/blind để đọc bệnh nhân ngoài khoa và dữ liệu các bảng khác (users, password hash).

Gộp các phát hiện: `codeql:py/sql-injection:app/medicare/patient/service.py:80`, `semgrep:python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text:app/medicare/patient/service.py:80`, `semgrep:security.semgrep.medicare.sqlalchemy-text-fstring:app/medicare/patient/service.py:80`

**Đề xuất sửa:** Trong `service.advanced_search`, bỏ `text(f"...")`; dùng toán tử SQLAlchemy với bound parameter, ví dụ `Patient.address.icontains(area.strip(), autoescape=True)`. Đồng thời giới hạn độ dài `area` phía server trong router và thêm test với payload chứa dấu nháy.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app (app/medicare/main.py) chỉ có CatchAllErrors, Session và Metrics middleware; không có middleware nào đặt X-Frame-Options hay CSP frame-ancestors (search toàn repo không thấy). Trang có thể bị nhúng iframe (clickjacking). | Thêm một middleware bảo mật trong `create_app` (app/medicare/main.py) đặt `X-Frame-Options: DENY` và `Content-Security-Policy` có `frame-ancestors 'none'` cho mọi response. |
| xác nhận | MEDIUM | 10038 (zap) | `GET /login`, `POST /appointments`, `POST /appointments/{appointment_id}/cancel`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Ứng dụng không đặt X-Content-Type-Options và CSP (không có middleware tương ứng trong app/medicare/main.py). | Middleware security headers trong `create_app` đặt `X-Content-Type-Options: nosniff` và một CSP chặt cho mọi response. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Không có middleware đặt X-Content-Type-Options: nosniff (app/medicare/main.py). | Middleware security headers trong `create_app` đặt `X-Content-Type-Options: nosniff`. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 38.7 s · 7 lần gọi LLM · 20 lần gọi công cụ · 125125 token vào / 5956 token ra · ≈ $0.3098 · chạm giới hạn: không</sub>
