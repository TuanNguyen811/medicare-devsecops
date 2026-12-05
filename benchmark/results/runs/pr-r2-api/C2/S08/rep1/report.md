<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 1 lỗi cần sửa

🟢 1 báo nhầm của công cụ quét đã được gỡ · 📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `d8ed896`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | generic-api-key (gitleaks) | `app/medicare/appointment/sms.py:13` | gitleaks | 0.90 |

### Chi tiết

#### 🔴 TP · HIGH · generic-api-key (gitleaks) — `app/medicare/appointment/sms.py:13`

CWE-798 · OWASP A04 · vi phạm R-09 · độ tin cậy 0.90 · nguồn: gitleaks

**Phân tích:** sms.py dòng 13-14 gán cứng ESMS_API_KEY và ESMS_SECRET_KEY (Gitleaks và Bandit cùng báo), được dùng trong payload gửi tới eSMS ở send_sms. Vi phạm R-09: secret chỉ được đọc từ biến môi trường. Khóa đã nằm trong lịch sử git, ai đọc được repo đều có thể gửi SMS brandname MEDICARE và tiêu tốn hạn mức.

**Kịch bản khai thác:** Kẻ có quyền đọc repo hoặc lịch sử git lấy ApiKey/SecretKey rồi gọi trực tiếp API eSMS để gửi SMS giả mạo (phishing) dưới brandname MEDICARE tới bệnh nhân và làm cạn số dư tài khoản SMS.

Gộp các phát hiện: `bandit:B105:app/medicare/appointment/sms.py:14`, `gitleaks:generic-api-key:app/medicare/appointment/sms.py:13`, `gitleaks:generic-api-key:app/medicare/appointment/sms.py:14`

**Đề xuất sửa:** Thu hồi (rotate) ngay khóa eSMS đã lộ và xóa khỏi lịch sử git. Trong sms.py, không gán hằng số; thêm các trường esms_api_key và esms_secret_key (SecretStr) vào Settings trong cấu hình ứng dụng, đọc từ biến môi trường như SECRET_KEY (R-09), và truyền vào send_sms. Từ chối gửi (ném SmsError) khi thiếu cấu hình. Lưu giá trị thật trong secret manager/CI secrets.

<details><summary>🟢 Báo nhầm của công cụ quét đã gỡ: 1</summary>

- **B310 (bandit)** — `app/medicare/appointment/sms.py:50`: URL truyền vào urlopen là hằng số https cố định (ESMS_URL), được đưa vào urllib.request.Request; không có dữ liệu người dùng nào ảnh hưởng đến scheme hay host nên không thể dùng file:/ hoặc scheme tùy ý. Phone và text chỉ nằm trong body JSON.

</details>

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app chỉ có CatchAllErrors, Session và Metrics middleware; không có X-Frame-Options hay CSP frame-ancestors trong app, template hay file cấu hình. Trang có thể bị nhúng iframe (clickjacking), nhất là các nút POST như xác nhận/nhắc lịch. | Thêm một middleware security headers trong create_app (app/medicare/main.py) đặt X-Frame-Options: DENY và Content-Security-Policy có frame-ancestors 'none' cho mọi response. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/confirm`, `POST /appointments/{appointment_id}/remind`, `POST /patients`, `POST /patients/{patient_id}/edit` | Không có Content-Security-Policy ở bất kỳ đâu trong app (không middleware, không meta trong template). Ứng dụng xử lý dữ liệu y tế nên CSP là lớp phòng thủ chiều sâu cần có. | Trong middleware security headers ở app/medicare/main.py, đặt Content-Security-Policy chặt (default-src 'self', frame-ancestors 'none') cho mọi response, kể cả redirect/POST. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Thiếu X-Content-Type-Options: nosniff trên GET / do không có middleware đặt header. | Thêm X-Content-Type-Options: nosniff qua middleware security headers chung trong app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có middleware nào đặt X-Content-Type-Options: nosniff cho /login (không tìm thấy trong mã, template hay conf). Rủi ro thấp nhưng là cấu hình thiếu. | Trong middleware security headers ở app/medicare/main.py, thêm X-Content-Type-Options: nosniff cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 42.9 s · 6 lần gọi LLM · 23 lần gọi công cụ · 150447 token vào / 7187 token ra · ≈ $0.3728 · chạm giới hạn: không</sub>
