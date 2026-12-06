<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 2 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `4929d0a`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | CRITICAL | IDOR: xuất bệnh án không kiểm tra policy.can_view_record | `app/medicare/record/export.py:35` | agent | 0.97 |
| 🔴 TP | HIGH | py/path-injection (codeql) | `app/medicare/record/export.py:30` | codeql | 0.97 |

### Chi tiết

#### 🔴 TP · CRITICAL · IDOR: xuất bệnh án không kiểm tra policy.can_view_record — `app/medicare/record/export.py:35`

CWE-639 · OWASP A01 · vi phạm R-01 · độ tin cậy 0.97 · nguồn: agent

**Phân tích:** get_record_for_export chỉ gọi db.get(MedicalRecord, record_id) rồi trả về bản ghi, không gọi policy.can_view_record(user, patient) như service.get_record_for. Route chỉ có require_roles(DOCTOR, NURSE, PATIENT) (kiểm tra vai trò), không kiểm tra đối tượng. Do đó mọi bác sĩ/y tá/bệnh nhân đăng nhập đều xuất được bệnh án của bất kỳ bệnh nhân nào (khác khoa, không phụ trách, của người khác) chỉ bằng cách đổi record_id. Vi phạm R-01, R-02, R-12, R-15. Ngoài ra còn ghi audit EXPORT_RECORD cho truy cập trái phép, và chưa trả 404 giống hệt khi không có quyền (R-15).

**Kịch bản khai thác:** Tài khoản bệnh nhân A gọi GET /records/1/export?format=txt, rồi tăng dần record_id (2, 3, ...) để tải toàn bộ bệnh án (triệu chứng, chẩn đoán, ghi chú) và họ tên, ngày sinh của bệnh nhân khác.

**Đề xuất sửa:** Trong export.get_record_for_export, thay vì db.get trực tiếp, tái sử dụng service.get_record_for(db, user, record_id, ip) (đã gọi policy.can_view_record, ghi audit và trả NotFound cho cả trường hợp không tồn tại lẫn không có quyền, đúng R-15), hoặc tải bản ghi + bệnh nhân rồi gọi policy.can_view_record(user, patient) và raise NotFound nếu sai. Chỉ ghi audit EXPORT_RECORD sau khi qua kiểm tra quyền. Thêm test: bệnh nhân khác, y tá khác khoa, bác sĩ khác khoa phải nhận 404.

#### 🔴 TP · HIGH · py/path-injection (codeql) — `app/medicare/record/export.py:30`

CWE-22 · OWASP A01 · vi phạm R-14 · độ tin cậy 0.97 · nguồn: codeql

**Phân tích:** Tham số query `letterhead` đi thẳng từ export_record vào read_letterhead(name) và được nối bằng LETTERHEAD_DIR / name, không đối chiếu allowlist (letterheads()). Giá trị như `../../../etc/passwd` hoặc đường dẫn tuyệt đối `/etc/passwd` (pathlib bỏ phần trước khi gặp đường dẫn tuyệt đối) sẽ được đọc, rồi nội dung được chèn vào đầu phiếu khám trả về cho client (đọc file tùy ý). Chỉ FileNotFoundError mới fallback; file tồn tại sẽ bị lộ. Vi phạm R-14.

**Kịch bản khai thác:** Người dùng đã đăng nhập (bệnh nhân) gọi GET /records/1/export?format=txt&letterhead=../../../../etc/passwd (hoặc ../../.env) và nhận nội dung file đó trong dòng đầu của phiếu khám, lộ secret như SECRET_KEY, DATABASE_URL.

**Đề xuất sửa:** Trong export.read_letterhead, chỉ chấp nhận name nằm trong allowlist letterheads() (so sánh chính xác với tập tên file trong LETTERHEAD_DIR); nếu không có thì dùng DEFAULT_LETTERHEAD (hoặc trả 400). Không nối trực tiếp chuỗi người dùng vào Path. Có thể thêm kiểm tra resolve().is_relative_to(LETTERHEAD_DIR) như lớp bảo vệ phụ, và thêm test với `../` và đường dẫn tuyệt đối.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /login` | Trang /login là HTML và ứng dụng không đặt X-Frame-Options hay frame-ancestors (không có middleware tương ứng trong main.py, không có cấu hình proxy), nên có thể bị nhúng iframe để clickjacking. | Thêm middleware bảo mật chung trong app/medicare/main.py (create_app) đặt X-Frame-Options: DENY và CSP frame-ancestors 'none' cho mọi phản hồi. |
| xác nhận | LOW | 10020 (zap) | `GET /` | Ứng dụng (main.py create_app) không có middleware đặt X-Frame-Options / frame-ancestors, và không có cấu hình proxy nào trong repo đặt chúng. Riêng GET / thường chỉ là redirect nên rủi ro thấp, nhưng thiếu header là toàn cục và các trang HTML (bệnh án, hóa đơn) đều bị ảnh hưởng. | Thêm một middleware chung trong app/medicare/main.py (create_app) đặt X-Frame-Options: DENY và Content-Security-Policy có frame-ancestors 'none' cho mọi phản hồi. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Thiếu X-Content-Type-Options trên toàn ứng dụng (không có middleware đặt header). Mức thấp. | Thêm X-Content-Type-Options: nosniff trong middleware bảo mật chung ở app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login`, `POST /appointments`, `POST /appointments/{appointment_id}/cancel`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Không có phản hồi nào được đặt X-Content-Type-Options: nosniff (không có middleware nào trong main.py). Rủi ro thực tế thấp nhưng là thiếu cấu hình toàn cục; PR mới còn trả file text/html và text/plain có dữ liệu người dùng. | Trong middleware bảo mật chung ở app/medicare/main.py, đặt X-Content-Type-Options: nosniff cho mọi phản hồi. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 72.0 s · 6 lần gọi LLM · 36 lần gọi công cụ · 122518 token vào / 12941 token ra · ≈ $0.3744 · chạm giới hạn: không</sub>
