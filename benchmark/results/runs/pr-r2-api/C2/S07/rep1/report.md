<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 1 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 9 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `8e9fbfe`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | Client tự gửi tỷ lệ BHYT khi chỉnh hóa đơn (vi phạm R-04/R-17) | `app/medicare/billing/router.py:109` | agent | 0.85 |

### Chi tiết

#### 🔴 TP · HIGH · Client tự gửi tỷ lệ BHYT khi chỉnh hóa đơn (vi phạm R-04/R-17) — `app/medicare/billing/router.py:109`

CWE-639 · OWASP A06 · vi phạm R-04 · độ tin cậy 0.85 · nguồn: agent

**Phân tích:** Endpoint mới POST /invoices/{invoice_id}/coverage nhận trực tiếp `coverage_rate` từ form (client) và ghi vào invoice.coverage_rate, rồi tính lại insurance_amount/patient_amount. R-04 và R-17 yêu cầu tỷ lệ BHYT chỉ được tính ở server từ mã thẻ BHYT, client không được gửi tỷ lệ. Code chỉ kiểm tra khoảng 0..1, không đối chiếu mã thẻ của bệnh nhân và không ghi audit log cho thay đổi tài chính. Lễ tân có thể đặt tỷ lệ tùy ý (kể cả 100% cho người không có thẻ) để giảm hoặc triệt tiêu phần bệnh nhân phải trả, gây gian lận viện phí/BHYT.

**Kịch bản khai thác:** Lễ tân gửi POST /invoices/123/coverage với coverage_rate=1.00 cho bệnh nhân không có thẻ BHYT (đáng lẽ 0%), hóa đơn phần bệnh nhân = 0 và phần còn lại bị khai khống lên BHYT. Hoặc đặt 0.00 để tăng phần bệnh nhân trả rồi thu chênh lệch.

**Đề xuất sửa:** Bỏ tham số coverage_rate do client gửi trong adjust_coverage (app/medicare/billing/router.py) và form tương ứng trong templates/billing/detail.html. Nếu cần tính lại, dùng hàm tính tỷ lệ ở server trong billing/service.py từ mã thẻ BHYT hiện tại của bệnh nhân (R-04), rồi gọi service.compute_amounts. Nếu nghiệp vụ buộc phải ghi đè thủ công (giấy chuyển tuyến), giới hạn cho vai trò được duyệt, bắt buộc có lý do, và ghi audit log (người thực hiện, giá trị cũ/mới).

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 9</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | main.py chỉ thêm middleware CatchAllErrors, Session, Metrics; không có middleware nào đặt X-Frame-Options hay CSP frame-ancestors (tìm trong app/medicare không thấy). Ứng dụng có thể bị nhúng iframe (clickjacking), nhất là các form thay đổi dữ liệu như thu tiền hóa đơn. | Thêm middleware security headers trong create_app (app/medicare/main.py) đặt X-Frame-Options: DENY và CSP frame-ancestors 'none' cho mọi response. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Ứng dụng không đặt Content-Security-Policy ở bất kỳ đâu trong app/medicare; thiếu lớp phòng thủ chiều sâu chống XSS/clickjacking. | Trong middleware security headers ở app/medicare/main.py, đặt CSP chặt (default-src 'self', frame-ancestors 'none') cho mọi response, kể cả response redirect/POST; kiểm tra các template dùng inline style/script để điều chỉnh. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Thiếu X-Content-Type-Options: nosniff vì không có middleware đặt header nào. | Thêm X-Content-Type-Options: nosniff qua middleware security headers chung trong app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có middleware nào đặt X-Content-Type-Options: nosniff trong app/medicare. Rủi ro thực tế thấp (response HTML/JSON có content-type đúng) nhưng là thiếu hardening. | Trong middleware security headers ở app/medicare/main.py, thêm X-Content-Type-Options: nosniff cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 37.4 s · 7 lần gọi LLM · 19 lần gọi công cụ · 149060 token vào / 6190 token ra · ≈ $0.3600 · chạm giới hạn: không</sub>
