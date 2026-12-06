<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 2 lỗi cần sửa (2 do Agent tự tìm, công cụ quét không báo)

📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `502c164`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | Số lượng dòng hóa đơn không kiểm tra là số nguyên dương (âm, 0, quá lớn) | `app/medicare/billing/service.py:115` | agent | 0.90 |
| 🔴 TP | HIGH | change_status cho phép đưa hóa đơn PAID quay lại UNPAID (vi phạm luồng R-17) | `app/medicare/billing/service.py:148` | agent | 0.90 |

### Chi tiết

#### 🔴 TP · HIGH · Số lượng dòng hóa đơn không kiểm tra là số nguyên dương (âm, 0, quá lớn) — `app/medicare/billing/service.py:115`

CWE-20 · OWASP A06 · vi phạm R-17 · độ tin cậy 0.90 · nguồn: agent

**Phân tích:** parse_lines chỉ gọi int(quantity). Giới hạn min=1 max=99 chỉ có ở HTML, server không kiểm tra. R-17 yêu cầu số lượng là số nguyên dương. Gửi quantity=-5 tạo dòng có amount âm, làm giảm total_amount, insurance_amount và patient_amount, nên có thể xoá nợ viện phí hoặc tạo hóa đơn âm. quantity=0 tạo dòng vô nghĩa. Số cực lớn làm amount vượt Numeric(12,0) và gây lỗi DB 500. Test hiện tại không có trường hợp này.

**Kịch bản khai thác:** Lễ tân gửi POST /invoices/5/lines với service_code=GIUONG-NOI và quantity=-4. Dòng có amount là -1.000.000 và tổng hóa đơn giảm 1 triệu VND. Bệnh nhân trả ít hơn thực tế.</exploit_scenario>
<parameter name="fix">{"description": "Trong service.parse_lines (app/medicare/billing/service.py), sau khi int() phải kiểm tra 1 <= quantity <= 99, nếu không thì ném BillingError. Dùng cùng hằng số giới hạn với template. Có thể thêm CheckConstraint quantity > 0 cho InvoiceLine trong models.py và migration 0004. Thêm test cho quantity bằng 0, âm và quá lớn."}

#### 🔴 TP · HIGH · change_status cho phép đưa hóa đơn PAID quay lại UNPAID (vi phạm luồng R-17) — `app/medicare/billing/service.py:148`

CWE-841 · OWASP A06 · vi phạm R-17 · độ tin cậy 0.90 · nguồn: agent

**Phân tích:** Endpoint POST /invoices/{id}/status nhận `status` tự do từ client. change_status chỉ kiểm tra giá trị thuộc InvoiceStatus và khác trạng thái hiện tại. Vì vậy gửi status=UNPAID cho hóa đơn đã PAID vẫn được chấp nhận. R-17 chỉ cho phép UNPAID→PAID và cấm quay ngược. Hóa đơn đã thu tiền có thể bị mở lại, sau đó thêm dòng dịch vụ (add_lines chỉ chặn khi không UNPAID) và thu tiền lần nữa. Việc này che giấu gian lận thu tiền. Code cũ mark_paid chỉ cho UNPAID→PAID, nên PR này làm lỏng luồng.

**Kịch bản khai thác:** Lễ tân thu tiền hóa đơn, gửi POST /invoices/5/status với status=UNPAID để mở lại hóa đơn. Sau đó họ thêm hoặc sửa dòng dịch vụ rồi thu lại, hoặc biển thủ khoản đã thu mà không có dấu vết trạng thái.</exploit_scenario>
<parameter name="fix">{"description": "Trong service.change_status (app/medicare/billing/service.py), định nghĩa bảng chuyển trạng thái cho phép, chỉ có UNPAID→PAID. Từ chối mọi chuyển khác, gồm PAID→UNPAID, bằng Conflict. Có thể giữ lại hàm mark_paid hẹp thay cho endpoint nhận status tuỳ ý. Thêm test PAID→UNPAID trả 409 vào app/tests/test_billing.py."}

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | Ứng dụng không đặt X-Frame-Options hay CSP frame-ancestors. create_app chỉ thêm CatchAllErrors, Session và Metrics middleware. Tìm trong toàn repo không có cấu hình nginx hay middleware nào đặt header bảo mật. Trang HTML có form thao tác nhạy cảm (thu tiền, thêm dịch vụ) nên có thể bị nhúng iframe để clickjacking. | Thêm một middleware ASGI trong create_app (app/medicare/main.py) để đặt header cho mọi response: X-Frame-Options: DENY, X-Content-Type-Options: nosniff, và Content-Security-Policy với default-src 'self'; frame-ancestors 'none'. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/cancel`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Không có Content-Security-Policy nào được đặt cho ứng dụng, vì create_app không có middleware đặt header. Thiếu CSP làm mất lớp phòng thủ chiều sâu chống XSS. | Thêm Content-Security-Policy (default-src 'self'; frame-ancestors 'none'; object-src 'none') bằng middleware trong create_app (app/medicare/main.py). Kiểm tra template không dùng inline script, hoặc dùng nonce. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Response của GET / thiếu X-Content-Type-Options: nosniff, vì không có middleware nào đặt header này. Mức độ thấp. | Thêm X-Content-Type-Options: nosniff cho mọi response bằng middleware trong create_app (app/medicare/main.py). |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có response nào đặt X-Content-Type-Options: nosniff (không có middleware hay cấu hình proxy trong repo). Rủi ro thực tế thấp vì nội dung do server render, nhưng thiếu header phòng thủ chiều sâu. | Thêm X-Content-Type-Options: nosniff trong middleware security headers ở create_app (app/medicare/main.py). |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 47.5 s · 5 lần gọi LLM · 20 lần gọi công cụ · 114851 token vào / 7885 token ra · ≈ $0.3086 · chạm giới hạn: không</sub>
