<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 2 lỗi cần sửa (2 do Agent tự tìm, công cụ quét không báo)

📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `f4786c7`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | Số lượng dòng hóa đơn không kiểm tra số dương (0/âm/quá lớn) | `app/medicare/billing/service.py:106` | agent | 0.90 |
| 🔴 TP | HIGH | Hóa đơn có thể chuyển ngược PAID → UNPAID qua /invoices/{id}/status | `app/medicare/billing/service.py:146` | agent | 0.90 |

### Chi tiết

#### 🔴 TP · HIGH · Số lượng dòng hóa đơn không kiểm tra số dương (0/âm/quá lớn) — `app/medicare/billing/service.py:106`

CWE-20 · OWASP A06 · vi phạm R-17 · độ tin cậy 0.90 · nguồn: agent

**Phân tích:** parse_lines chỉ gọi int(quantity), không kiểm tra > 0 hay giới hạn trên; ràng buộc min=1 max=99 chỉ ở HTML phía client. R-17 yêu cầu số lượng là số nguyên dương. Gửi quantity=-5 tạo amount âm, làm giảm total_amount, insurance_amount và patient_amount (có thể âm); số rất lớn gây tràn Numeric(12,0) → lỗi DB.

**Kịch bản khai thác:** Lễ tân POST /invoices/5/lines với service_code=GIUONG-NOI, quantity=-100 làm tổng hóa đơn giảm 25.000.000 VND, hoặc trừ về âm để xóa nợ bệnh nhân.

**Đề xuất sửa:** Trong service.parse_lines (app/medicare/billing/service.py) sau int(quantity) từ chối khi quantity < 1 hoặc vượt giới hạn tối đa (ví dụ 99) bằng BillingError; có thể thêm CheckConstraint quantity > 0 trên InvoiceLine và migration 0004. Thêm test với quantity 0 và âm.

#### 🔴 TP · HIGH · Hóa đơn có thể chuyển ngược PAID → UNPAID qua /invoices/{id}/status — `app/medicare/billing/service.py:146`

CWE-841 · OWASP A06 · vi phạm R-17 · độ tin cậy 0.90 · nguồn: agent

**Phân tích:** change_status chấp nhận bất kỳ giá trị nào thuộc InvoiceStatus do client gửi lên và chỉ từ chối khi trạng thái trùng. Do đó lễ tân gửi status=UNPAID cho hóa đơn đã PAID sẽ đưa hóa đơn quay ngược, vi phạm R-17 (chỉ UNPAID→PAID, không quay ngược). Sau đó có thể thêm dòng dịch vụ vào hóa đơn đã thu tiền (add_lines chỉ chặn khi không UNPAID) và đổi tổng tiền; chuyển lại PAID tạo vòng gian lận/thất thoát. Bản cũ mark_paid chỉ cho phép UNPAID→PAID.

**Kịch bản khai thác:** Lễ tân POST /invoices/5/status với status=UNPAID (CSRF token hợp lệ) trên hóa đơn đã thu; thêm/sửa dịch vụ hoặc thu lại và biển thủ tiền đã thu, không có dấu vết.

**Đề xuất sửa:** Trong service.change_status (app/medicare/billing/service.py) chỉ cho phép chuyển UNPAID → PAID bằng bảng transition cho phép phía server; mọi chuyển khác (đặc biệt PAID → UNPAID) phải raise Conflict. Cân nhắc quay lại endpoint /pay riêng, không nhận trạng thái đích từ client. Thêm test cho trường hợp PAID→UNPAID.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | Ứng dụng không đặt X-Frame-Options hay CSP frame-ancestors ở đâu (tìm toàn repo không thấy; create_app chỉ có middleware CatchAllErrors, Session, Metrics). Trang có thể bị nhúng iframe → clickjacking, đặc biệt trên form thu tiền/thêm dịch vụ. | Thêm một middleware security headers trong app/medicare/main.py (create_app) đặt X-Frame-Options: DENY và CSP frame-ancestors 'none' cho mọi response. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/cancel`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Ứng dụng không đặt Content-Security-Policy ở đâu cả; thiếu lớp phòng thủ chiều sâu chống XSS/clickjacking. | Trong middleware security headers ở app/medicare/main.py, đặt CSP chặt (default-src 'self', frame-ancestors 'none') cho mọi response. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Thiếu X-Content-Type-Options: nosniff vì không có middleware nào đặt header. | Thêm X-Content-Type-Options: nosniff qua middleware chung trong app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có X-Content-Type-Options: nosniff ở đâu trong app (không middleware nào đặt). Rủi ro thấp nhưng là cấu hình thiếu. | Trong middleware security headers ở app/medicare/main.py, thêm X-Content-Type-Options: nosniff cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 65.2 s · 7 lần gọi LLM · 30 lần gọi công cụ · 215354 token vào / 11374 token ra · ≈ $0.5444 · chạm giới hạn: không</sub>
