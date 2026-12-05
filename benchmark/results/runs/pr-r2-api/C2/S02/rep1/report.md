<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 2 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `35d425f`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | CRITICAL | IDOR: export bệnh án không kiểm tra policy.can_view_record | `app/medicare/record/export.py:35` | agent | 0.95 |
| 🔴 TP | HIGH | py/path-injection (codeql) | `app/medicare/record/export.py:30` | codeql | 0.95 |

### Chi tiết

#### 🔴 TP · CRITICAL · IDOR: export bệnh án không kiểm tra policy.can_view_record — `app/medicare/record/export.py:35`

CWE-639 · OWASP A01 · vi phạm R-02 · độ tin cậy 0.95 · nguồn: agent

**Phân tích:** `get_record_for_export` chỉ gọi `db.get(MedicalRecord, record_id)` rồi trả về, không gọi `policy.can_view_record(user, patient)` như `service.get_record_for`. Route chỉ giới hạn theo vai trò (DOCTOR/NURSE/PATIENT) nên bất kỳ bác sĩ/y tá khác khoa, hoặc bệnh nhân bất kỳ, đều xuất được bệnh án của người khác (chẩn đoán, triệu chứng, ghi chú). Vi phạm R-01, R-02, R-12; ngoài ra đối tượng không có quyền không trả 404 (R-15) và việc truy cập trái phép vẫn bị ghi audit như hợp lệ. Test `test_patient_exports_own_record` chỉ kiểm tra trường hợp hợp lệ, không có test cross-patient.

**Kịch bản khai thác:** Bệnh nhân A đăng nhập, duyệt GET /records/1/export, /records/2/export... (ID tuần tự) và tải bệnh án của mọi bệnh nhân khác.

**Đề xuất sửa:** Trong export.get_record_for_export, thay vì db.get thô, dùng lại `service.get_record_for` (hoặc `_load` + `policy.can_view_record(user, patient)`); nếu không có quyền thì tăng `metrics.authz_denied("record")` và raise NotFound (404 giống hệt không tồn tại, R-15) trước khi ghi audit/render. Thêm test: bệnh nhân khác, bác sĩ/y tá khác khoa phải nhận 404.

#### 🔴 TP · HIGH · py/path-injection (codeql) — `app/medicare/record/export.py:30`

CWE-22 · OWASP A01 · vi phạm R-14 · độ tin cậy 0.95 · nguồn: codeql

**Phân tích:** Tham số query `letterhead` đi thẳng từ router vào `read_letterhead(name)` và được nối `LETTERHEAD_DIR / name` mà không đối chiếu allowlist hay kiểm tra thoát thư mục. Với `../../...` hoặc đường dẫn tuyệt đối (pathlib bỏ qua LETTERHEAD_DIR khi `name` là absolute) kẻ tấn công đọc được file .txt/UTF-8 bất kỳ (ví dụ /etc/passwd, file cấu hình, .env) và nội dung được chèn vào phiếu xuất. Vi phạm R-14. Hàm `letterheads()` đã có danh sách file hợp lệ nhưng không được dùng để kiểm tra.

**Kịch bản khai thác:** Người dùng đăng nhập (vai trò PATIENT) gọi GET /records/<id>/export?format=txt&letterhead=/etc/passwd hoặc ../../../app/.env; nội dung file xuất hiện ở đầu phiếu TXT/HTML trả về.

**Đề xuất sửa:** Trong export.py, `read_letterhead` chỉ chấp nhận `name` nằm trong allowlist `letterheads()` (so khớp chính xác tên file); nếu không khớp thì dùng DEFAULT_LETTERHEAD hoặc trả 400. Có thể bổ sung kiểm tra `path.resolve().parent == LETTERHEAD_DIR`. Không bao giờ nối trực tiếp giá trị từ client vào đường dẫn (R-14).

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | Ứng dụng không đặt X-Frame-Options hay CSP frame-ancestors ở đâu (tìm toàn repo; main.py chỉ có CatchAllErrors, Session, Metrics middleware). Có nguy cơ clickjacking. | Thêm middleware security headers trong app/medicare/main.py (create_app) đặt X-Frame-Options: DENY (hoặc CSP frame-ancestors 'none') cho mọi response. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/cancel`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Không có Content-Security-Policy ở đâu trong app, nên phản hồi của POST /appointments cũng thiếu CSP. | Trong middleware security headers ở app/medicare/main.py, đặt Content-Security-Policy chặt (default-src 'self', frame-ancestors 'none') cho mọi response. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Thiếu X-Content-Type-Options: nosniff trên GET / do không có middleware chung đặt header. | Thêm X-Content-Type-Options: nosniff qua middleware security headers chung trong app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Thiếu X-Content-Type-Options: nosniff trên /login; không có middleware nào đặt header. Rủi ro thấp nhưng là cấu hình thiếu thật. | Trong middleware security headers ở app/medicare/main.py, thêm X-Content-Type-Options: nosniff cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 43.5 s · 5 lần gọi LLM · 20 lần gọi công cụ · 110941 token vào / 7035 token ra · ≈ $0.2922 · chạm giới hạn: không</sub>
