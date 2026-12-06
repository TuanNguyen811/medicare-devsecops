<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 1 lỗi cần sửa

🟢 1 báo nhầm của công cụ quét đã được gỡ · 📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `03980a9`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | generic-api-key (gitleaks) | `app/medicare/appointment/sms.py:13` | gitleaks | 0.90 |

### Chi tiết

#### 🔴 TP · HIGH · generic-api-key (gitleaks) — `app/medicare/appointment/sms.py:13`

CWE-798 · OWASP A04 · vi phạm R-09 · độ tin cậy 0.90 · nguồn: gitleaks

**Phân tích:** sms.py dòng 13-14 gán cứng ESMS_API_KEY và ESMS_SECRET_KEY thành hằng số trong mã nguồn (được dùng ở dòng 36-37 trong payload gửi eSMS). Gitleaks và Bandit cùng báo. R-09 yêu cầu secret chỉ đọc từ biến môi trường. Khóa đã nằm trong lịch sử git nên coi như đã bị lộ.

**Kịch bản khai thác:** Bất kỳ ai đọc được repo có thể lấy ApiKey/SecretKey và gửi SMS brandname MEDICARE bằng chi phí của bệnh viện (smishing, giả mạo thương hiệu).

Gộp các phát hiện: `bandit:B105:app/medicare/appointment/sms.py:14`, `gitleaks:generic-api-key:app/medicare/appointment/sms.py:13`, `gitleaks:generic-api-key:app/medicare/appointment/sms.py:14`

**Đề xuất sửa:** Xóa giá trị khóa khỏi sms.py và thu hồi/xoay (rotate) ngay khóa trên eSMS.vn. Thêm esms_api_key và esms_secret_key (SecretStr) vào medicare.config.Settings, đọc từ biến môi trường như SECRET_KEY, rồi truyền vào send_sms. Làm sạch lịch sử git nếu cần và thêm gitleaks vào CI.

<details><summary>🟢 Báo nhầm của công cụ quét đã gỡ: 1</summary>

- **B310 (bandit)** — `app/medicare/appointment/sms.py:50`: urlopen nhận Request dựng từ hằng số ESMS_URL (https://rest.esms.vn/...), không có thành phần nào do người dùng điều khiển, nên không thể dùng scheme file:/ hay URL tùy ý. Số điện thoại và nội dung chỉ nằm trong body JSON. Không vi phạm R-14.

</details>

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app chỉ thêm CatchAllErrors, Session và Metrics middleware; không có nơi nào trong repo đặt X-Frame-Options hay frame-ancestors. Ứng dụng có thể bị nhúng iframe (clickjacking) trên các thao tác thay đổi dữ liệu. | Thêm một middleware bảo mật trong create_app (app/medicare/main.py) đặt X-Frame-Options: DENY (hoặc CSP frame-ancestors 'none') cho mọi response, gồm cả lỗi và /static. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/confirm`, `POST /appointments/{appointment_id}/remind`, `POST /patients`, `POST /patients/{patient_id}/edit` | Không có Content-Security-Policy nào được đặt trong ứng dụng; ứng dụng render Jinja2 chứa dữ liệu y tế nên CSP là lớp phòng thủ chiều sâu chống XSS. | Thêm Content-Security-Policy (default-src 'self'; frame-ancestors 'none'; object-src 'none') trong middleware security headers ở create_app (main.py), kiểm tra template không dùng inline script/style trước khi áp dụng. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Thiếu X-Content-Type-Options trên GET /; không có middleware đặt header này. | Thêm X-Content-Type-Options: nosniff trong middleware security headers ở create_app (main.py). |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có nơi nào trong repo đặt X-Content-Type-Options: nosniff; trang /login thiếu header này. Rủi ro thấp nhưng sửa dễ. | Trong middleware security headers ở create_app (main.py), thêm X-Content-Type-Options: nosniff cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 39.3 s · 4 lần gọi LLM · 19 lần gọi công cụ · 70558 token vào / 6654 token ra · ≈ $0.2077 · chạm giới hạn: không</sub>
