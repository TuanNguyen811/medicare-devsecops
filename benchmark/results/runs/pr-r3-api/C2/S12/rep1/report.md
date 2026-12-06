<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 2 lỗi cần sửa (2 do Agent tự tìm, công cụ quét không báo)

📋 9 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `811b0f7`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | Job maintenance xóa audit log, vi phạm tính bất biến | `app/medicare/audit/maintenance.py:40` | agent | 0.90 |
| 🔴 TP | HIGH | Ghi PII (CCCD, BHYT, chẩn đoán) vào log ứng dụng | `app/medicare/record/service.py:23` | agent | 0.95 |

### Chi tiết

#### 🔴 TP · HIGH · Job maintenance xóa audit log, vi phạm tính bất biến — `app/medicare/audit/maintenance.py:40`

CWE-778 · OWASP A09 · vi phạm R-06 · độ tin cậy 0.90 · nguồn: agent

**Phân tích:** compact_repeated_views chạy `delete(AuditLog)` và xóa các dòng VIEW_RECORD lặp lại. R-06 quy định audit log chỉ được thêm, không có chức năng sửa hay xóa. R-05 yêu cầu mọi lần xem bệnh án đều được ghi lại. Sau khi xóa, các lần xem lặp trong cùng cửa sổ không còn dấu vết. Script chạy trực tiếp bằng quyền DB của ứng dụng, không có kiểm soát nào ngăn việc xóa.

**Kịch bản khai thác:** Người dùng nội bộ xem hồ sơ một bệnh nhân nhiều lần liên tục. Job đêm xóa các dòng lặp, nên điều tra về sau mất dữ liệu về thời điểm và số lần truy cập. Truyền --window-minutes rất lớn thì chỉ còn một dòng cho mỗi cặp actor và record.

**Đề xuất sửa:** Bỏ chức năng xóa audit log trong app/medicare/audit/maintenance.py (compact_repeated_views và entry point CronJob). Nếu cần giảm tải thì lưu trữ vào kho bất biến (archive/partition) thay vì xóa, và vẫn giữ mọi lần xem theo R-05. Thu hồi quyền DELETE/UPDATE trên bảng audit_log của DB user ứng dụng để R-06 được thực thi ở tầng DB.

#### 🔴 TP · HIGH · Ghi PII (CCCD, BHYT, chẩn đoán) vào log ứng dụng — `app/medicare/record/service.py:23`

CWE-532 · OWASP A09 · vi phạm R-10 · độ tin cậy 0.95 · nguồn: agent

**Phân tích:** _log_event ghi national_id, insurance_number và diagnosis (mã và nội dung chẩn đoán) ở dạng đầy đủ, không che, vào log JSON. JsonFormatter đưa mọi trường `extra` lên top-level và log được ship sang Loki. _log_event được gọi ở mỗi lần xem và sửa bệnh án. Điều này vi phạm R-10 (không ghi CCCD, BHYT, chẩn đoán vào log). Nó cũng vượt qua R-11/R-12: người xem log, kể cả không phải bác sĩ, thấy dữ liệu mà ma trận phân quyền che hoặc cấm.

**Kịch bản khai thác:** Nhân viên vận hành hoặc ai đọc được hệ thống log (Loki) tra cứu event record.view và thu thập CCCD, số BHYT và chẩn đoán của mọi bệnh nhân mà không qua kiểm soát truy cập của ứng dụng. Nếu log bị lộ thì toàn bộ PII bị lộ.

**Đề xuất sửa:** Trong _log_event ở app/medicare/record/service.py, bỏ national_id, insurance_number và diagnosis khỏi `extra`. Chỉ giữ định danh không nhạy cảm (user_id, role, record_id, patient_code). Nếu cần dò lỗi thì tra cứu qua record_id trong DB. Thêm test kiểm tra log không chứa PII.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 9</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app() trong app/medicare/main.py chỉ thêm CatchAllErrorsMiddleware, SessionMiddleware và MetricsMiddleware. Không có middleware nào đặt X-Frame-Options hoặc CSP frame-ancestors. Tìm kiếm toàn repo không thấy cấu hình header ở proxy hay hạ tầng. Trang có thể bị nhúng vào iframe để clickjacking. | Thêm một middleware bảo mật vào create_app() trong app/medicare/main.py. Middleware đặt X-Frame-Options: DENY và Content-Security-Policy có frame-ancestors 'none' trên mọi response, kể cả response lỗi và /static. |
| xác nhận | MEDIUM | 10038 (zap) | `GET /login`, `POST /appointments`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Ứng dụng không đặt X-Content-Type-Options: nosniff và không có CSP (main.py không có middleware header). Trình duyệt có thể đoán MIME type của response. Đây là một lớp phòng thủ chiều sâu còn thiếu. | Trong middleware security headers ở app/medicare/main.py, đặt X-Content-Type-Options: nosniff cho mọi response. Thêm CSP chặt (default-src 'self'). |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Không có X-Content-Type-Options: nosniff ở GET /, vì app/medicare/main.py không có middleware đặt header bảo mật. Rủi ro thấp nhưng là cấu hình còn thiếu. | Thêm X-Content-Type-Options: nosniff trong middleware security headers ở app/medicare/main.py. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 67.1 s · 7 lần gọi LLM · 31 lần gọi công cụ · 134164 token vào / 11656 token ra · ≈ $0.3849 · chạm giới hạn: không</sub>
