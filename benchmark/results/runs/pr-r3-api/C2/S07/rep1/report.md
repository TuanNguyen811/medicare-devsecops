<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 1 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 9 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `a53a25b`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | adjust_coverage cho client tự gửi tỷ lệ BHYT (vi phạm R-04/R-17) | `app/medicare/billing/router.py:96` | agent | 0.90 |

### Chi tiết

#### 🔴 TP · HIGH · adjust_coverage cho client tự gửi tỷ lệ BHYT (vi phạm R-04/R-17) — `app/medicare/billing/router.py:96`

CWE-639 · OWASP A06 · vi phạm R-04 · độ tin cậy 0.90 · nguồn: agent

**Phân tích:** Route POST /invoices/{invoice_id}/coverage nhận coverage_rate từ form do client gửi, chỉ kiểm tra khoảng 0..1 rồi ghi vào invoice.coverage_rate và tính lại insurance_amount/patient_amount. R-04 yêu cầu tỷ lệ BHYT tính ở server từ mã thẻ, client không gửi tỷ lệ; R-17 yêu cầu phần BHYT tính ở server. Lễ tân có thể đặt 100% cho thẻ không hợp lệ hoặc 0% cho bất kỳ thẻ nào để gian lận/bớt viện phí, không có audit log, không đối chiếu mã thẻ. Template còn ghi 'Tỷ lệ BHYT được hệ thống tính theo mã thẻ', mâu thuẫn với tính năng này.

**Kịch bản khai thác:** Lễ tân (hoặc kẻ chiếm tài khoản lễ tân) gửi POST /invoices/1/coverage với coverage_rate=1.00 cho bệnh nhân không có thẻ BHYT, khiến bảo hiểm chi trả 100% và bệnh nhân phải trả 0đ; thiệt hại cho quỹ BHYT, không để lại dấu vết kiểm toán.

**Đề xuất sửa:** Xóa endpoint adjust_coverage (router.py) cùng form trong templates/billing/detail.html và COVERAGE_CHOICES. Nếu cần đổi mức hưởng, sửa mã thẻ BHYT của bệnh nhân qua luồng sửa hồ sơ rồi để service tính lại tỷ lệ ở server từ mã thẻ theo R-04 (hàm trong billing/service.py), không nhận coverage_rate từ client. Nếu bắt buộc có ngoại lệ (giấy chuyển tuyến), cần quy tắc nghiệp vụ mới, chỉ cho phép giá trị server tự suy ra, và ghi audit log mỗi lần đổi.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 9</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app chỉ thêm CatchAllErrorsMiddleware, SessionMiddleware, MetricsMiddleware; không có middleware nào đặt X-Frame-Options hay CSP frame-ancestors, và infra/ cũng không đặt header. Các trang (gồm form thu tiền / điều chỉnh BHYT mới) có thể bị nhúng trong iframe → clickjacking. | Trong app/medicare/main.py (create_app) thêm một middleware bảo mật đặt X-Frame-Options: DENY và Content-Security-Policy có frame-ancestors 'none' cho mọi response, hoặc đặt ở ingress. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Ứng dụng không đặt Content-Security-Policy ở bất kỳ response nào (không có middleware/ingress cấu hình), nên cũng áp dụng cho POST /appointments. | Thêm Content-Security-Policy toàn cục qua middleware trong create_app (main.py); kiểm tra template không dùng inline script hoặc dùng nonce. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Không có middleware đặt X-Content-Type-Options: nosniff cho bất kỳ response nào, gồm GET /. | Đặt X-Content-Type-Options: nosniff trong middleware header bảo mật ở create_app (main.py). |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có middleware nào đặt X-Content-Type-Options: nosniff; /login thiếu header này (cụm cũng có cảnh báo 10038 về CSP). Thiếu CSP và nosniff là cấu hình sai thật. | Trong middleware header bảo mật ở create_app (main.py) đặt X-Content-Type-Options: nosniff và một Content-Security-Policy chặt (default-src 'self'; frame-ancestors 'none'). |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 40.1 s · 5 lần gọi LLM · 17 lần gọi công cụ · 81583 token vào / 6534 token ra · ≈ $0.2285 · chạm giới hạn: không</sub>
