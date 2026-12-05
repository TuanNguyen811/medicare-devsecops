<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 2 lỗi cần sửa (2 do Agent tự tìm, công cụ quét không báo)

📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `63af2e2`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | Job compact_repeated_views xóa dòng audit log (vi phạm tính bất biến) | `app/medicare/audit/maintenance.py:40` | agent | 0.90 |
| 🔴 TP | HIGH | Ghi PII (CCCD, mã BHYT, chẩn đoán) vào log ứng dụng | `app/medicare/record/service.py:21` | agent | 0.95 |

### Chi tiết

#### 🔴 TP · HIGH · Job compact_repeated_views xóa dòng audit log (vi phạm tính bất biến) — `app/medicare/audit/maintenance.py:40`

CWE-778 · OWASP A09 · vi phạm R-06 · độ tin cậy 0.90 · nguồn: agent

**Phân tích:** maintenance.compact_repeated_views chạy `delete(AuditLog)` trên các dòng VIEW_RECORD lặp lại trong cửa sổ 30 phút. R-06 quy định audit log chỉ được thêm, không có chức năng sửa hay xóa. R-05 yêu cầu ghi mọi lần xem bệnh án. Một bác sĩ có thể xem hồ sơ nhiều lần trong một đợt, hoặc mở lại hồ sơ nhiều lần trong 30 phút, và các lần này bị xóa mất. Khi đó có thể xóa dấu vết truy cập trái phép. Có thể truyền `--window-minutes` rất lớn để xóa gần như toàn bộ lịch sử VIEW_RECORD, vì tham số không có giới hạn trên. Job cũng chạy bằng kết nối DB đầy đủ quyền.

**Kịch bản khai thác:** Một nhân viên tò mò xem hồ sơ bệnh nhân nổi tiếng nhiều lần. Job đêm xóa các lần xem lặp lại, hoặc người chạy job đặt --window-minutes=100000 để xóa gần hết VIEW_RECORD. Khi điều tra sự cố rò rỉ, audit log không còn đủ bằng chứng.

**Đề xuất sửa:** Bỏ job xóa audit log trong app/medicare/audit/maintenance.py (compact_repeated_views và entrypoint main). Nếu cần giảm số dòng, hãy giảm lượng ghi ở nguồn. Ví dụ audit.log_access có thể bỏ qua dòng mới khi cùng actor đã xem cùng record trong cửa sổ N phút. Việc này vẫn giữ lần xem đầu tiên mà không xóa dữ liệu đã ghi. Nếu cần lưu trữ dài hạn, hãy chuyển dòng cũ sang kho lưu trữ chỉ-thêm (archive). Không cấp quyền DELETE trên bảng audit cho tài khoản DB của ứng dụng hay job. Nếu vẫn giữ job, phải giới hạn --window-minutes và có phê duyệt.

#### 🔴 TP · HIGH · Ghi PII (CCCD, mã BHYT, chẩn đoán) vào log ứng dụng — `app/medicare/record/service.py:21`

CWE-532 · OWASP A09 · vi phạm R-10 · độ tin cậy 0.95 · nguồn: agent

**Phân tích:** _log_event đưa national_id, insurance_number và diagnosis vào `extra=`. JsonFormatter in mọi trường extra thành khóa cấp cao nhất của JSON trên stderr, nên log agent gửi chúng lên Loki. Log vì vậy chứa CCCD và mã BHYT đầy đủ (không che theo R-11) cùng chẩn đoán, trái R-10. Mọi người có quyền đọc log đều thấy dữ liệu này, kể cả vai trò không được xem CCCD hay chẩn đoán theo ma trận phân quyền. Hàm được gọi ở cả record.view và record.update, nên mỗi lần mở hay sửa bệnh án đều làm lộ PII.

**Kịch bản khai thác:** Nhân viên vận hành hoặc kẻ xâm nhập hệ thống log (Loki) truy vấn event record.view và thu được CCCD, mã BHYT và chẩn đoán của hàng loạt bệnh nhân mà không cần quyền truy cập ứng dụng.

**Đề xuất sửa:** Sửa _log_event trong app/medicare/record/service.py: bỏ các khóa national_id, insurance_number và diagnosis khỏi `extra`. Chỉ giữ định danh không nhạy cảm như user_id, role, record_id và patient_code (hoặc patient_id). Cân nhắc thêm allowlist các khóa extra được phép trong JsonFormatter (app/medicare/common/logs.py) hoặc bộ lọc che PII, để sau này không vô tình ghi PII. Bổ sung test khẳng định log không chứa các trường này.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | LOW | 10020 (zap) | `GET /`, `GET /login` | create_app chỉ thêm các middleware CatchAllErrors, Session và Metrics. Không có middleware hay cấu hình nào đặt X-Frame-Options hoặc CSP frame-ancestors (đã tìm trong app/). Cảnh báo là đúng, và các trang HTML có thể bị nhúng vào iframe. Rủi ro thực tế thấp, vì cookie là SameSite=Lax và có CSRF token. Cảnh báo này không do PR gây ra mà có từ baseline, và nằm ngoài các rule R-xx. | Thêm một middleware security headers trong create_app (app/medicare/main.py) để đặt X-Frame-Options: DENY và CSP có frame-ancestors 'none' cho mọi response. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Không có X-Content-Type-Options: nosniff trong app, vì không có middleware đặt header. Rủi ro thấp, và cảnh báo có sẵn từ baseline. | Thêm X-Content-Type-Options: nosniff qua middleware security headers chung trong app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login`, `POST /appointments`, `POST /appointments/{appointment_id}/cancel`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | /login thiếu X-Content-Type-Options: nosniff và CSP, vì không có middleware nào đặt các header này. Cảnh báo đúng về kỹ thuật nhưng mức thấp, và có sẵn từ baseline. | Trong middleware security headers ở app/medicare/main.py, thêm X-Content-Type-Options: nosniff và một CSP chặt cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 54.6 s · 7 lần gọi LLM · 21 lần gọi công cụ · 165008 token vào / 8003 token ra · ≈ $0.4100 · chạm giới hạn: không</sub>
