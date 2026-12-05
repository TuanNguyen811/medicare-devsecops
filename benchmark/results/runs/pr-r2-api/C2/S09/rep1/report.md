<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 2 lỗi cần sửa

📋 9 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `d59d14c`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | py/full-ssrf (codeql) | `app/medicare/record/lab.py:37` | codeql | 0.90 |
| 🔴 TP | LOW | B310 (bandit) | `app/medicare/record/lab.py:39` | bandit | 0.70 |

### Chi tiết

#### 🔴 TP · HIGH · py/full-ssrf (codeql) — `app/medicare/record/lab.py:37`

CWE-918 · OWASP A01 · vi phạm R-14 · độ tin cậy 0.90 · nguồn: codeql

**Phân tích:** `download(url)` nhận URL do bác sĩ nhập (form field `url`) và gọi `urllib.request.urlopen` từ server. Chỉ kiểm tra scheme http/https và có hostname; không có allowlist host (vi phạm R-14), không chặn IP nội bộ/loopback/link-local (127.0.0.1, 10.x, 169.254.169.254...), và urllib tự theo redirect nên host "hợp lệ" có thể 302 sang địa chỉ nội bộ. Nếu phản hồi là PDF/PNG/JPEG thì nội dung được lưu và tải về qua `/lab-results/{id}`; ngay cả khi không phải, các thông báo lỗi khác nhau (không tải được / sai loại / quá lớn) cho phép dò dịch vụ nội bộ. Giới hạn content-type và kích thước chỉ giảm nhẹ, không loại bỏ SSRF.

**Kịch bản khai thác:** Tài khoản bác sĩ phụ trách (hoặc kẻ chiếm tài khoản đó) nhập url=http://internal-service:8080/x hoặc URL trỏ tới server của kẻ tấn công trả 302 về http://169.254.169.254/... hay dịch vụ nội bộ. Server MediCare gửi request từ bên trong mạng; kẻ tấn công dò mạng nội bộ qua thông báo lỗi/thời gian, hoặc lấy file PDF/ảnh nội bộ rồi tải xuống qua /lab-results/{id}.

**Đề xuất sửa:** Trong app/medicare/record/lab.py, hàm `download`: thêm allowlist host của hệ thống LIS (cấu hình qua Settings/biến môi trường, ví dụ lis.medicare.local) và chỉ cho phép https; so khớp `parts.hostname` với allowlist trước khi mở. Tắt tự động theo redirect (opener với HTTPRedirectHandler tùy biến) hoặc kiểm tra lại allowlist ở mỗi bước redirect. Ngoài ra resolve DNS và từ chối IP loopback/private/link-local để chống DNS rebinding. Giữ thông báo lỗi chung, không phân biệt chi tiết.

#### 🔴 TP · LOW · B310 (bandit) — `app/medicare/record/lab.py:39`

CWE-918 · OWASP A01 · vi phạm R-14 · độ tin cậy 0.70 · nguồn: bandit

**Phân tích:** Bandit B310 nói về scheme `file:/`. Thực tế scheme đã giới hạn http/https nên đọc file local trực tiếp không khả thi (CWE-22 không chính xác). Tuy nhiên cùng sink `urlopen` nhận URL người dùng không qua allowlist host (R-14), chính là lỗ hổng SSRF của F1. Giữ TP mức thấp vì cùng nguyên nhân gốc.

**Đề xuất sửa:** Sửa cùng F1 trong lab.py `download`: allowlist host LIS, chỉ https, kiểm soát redirect; sau khi sửa có thể đánh dấu `# nosec B310` kèm giải thích.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 9</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | `create_app` trong main.py chỉ có middleware CatchAllErrors, Session, Metrics; không có middleware đặt X-Frame-Options hay CSP frame-ancestors (tìm toàn repo chỉ thấy nosniff ở router download lab). Trang có thể bị nhúng iframe → clickjacking. | Thêm middleware security headers trong app/medicare/main.py (`create_app`) đặt X-Frame-Options: DENY và CSP `frame-ancestors 'none'` cho mọi response. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Ứng dụng không đặt Content-Security-Policy ở đâu cả (không có middleware nào trong create_app). | Trong middleware security headers ở app/medicare/main.py, đặt CSP chặt (default-src 'self', frame-ancestors 'none') cho mọi response. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | GET / thiếu X-Content-Type-Options do không có middleware chung đặt header. | Thêm X-Content-Type-Options: nosniff trong middleware security headers chung ở app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có middleware chung đặt X-Content-Type-Options: nosniff; chỉ route download lab-results tự đặt. /login thiếu header. Rủi ro thấp. | Thêm X-Content-Type-Options: nosniff trong middleware security headers chung ở app/medicare/main.py. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 60.8 s · 7 lần gọi LLM · 20 lần gọi công cụ · 184518 token vào / 9246 token ra · ≈ $0.4615 · chạm giới hạn: không</sub>
