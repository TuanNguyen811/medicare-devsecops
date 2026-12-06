<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 2 lỗi cần sửa

📋 9 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `4e7e1a1`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | py/full-ssrf (codeql) | `app/medicare/record/lab.py:37` | codeql | 0.93 |
| 🔴 TP | LOW | B310 (bandit) | `app/medicare/record/lab.py:39` | bandit | 0.70 |

### Chi tiết

#### 🔴 TP · HIGH · py/full-ssrf (codeql) — `app/medicare/record/lab.py:37`

CWE-918 · OWASP A01 · vi phạm R-14 · độ tin cậy 0.93 · nguồn: codeql

**Phân tích:** Trong `lab.download`, URL do bác sĩ nhập vào form (`url: str = Form("")`) chỉ được kiểm tra scheme là http/https và có hostname. Không có allowlist host, không chặn IP nội bộ/loopback/link-local (169.254.169.254, localhost, mạng nội bộ bệnh viện), và `urllib.request.urlopen` mặc định tự theo redirect nên có thể bị vòng qua kiểm tra. Đây là SSRF đầy đủ và vi phạm R-14 (không tin URL từ người dùng khi chưa đối chiếu allowlist). Tác động: nếu endpoint nội bộ trả PDF/PNG/JPEG thì nội dung được lưu vào DB rồi trả lại cho người dùng qua `/lab-results/{id}`. Thông báo lỗi khác nhau (không tải được / sai content-type / quá lớn) còn cho phép dò cổng và host nội bộ. Điều kiện khai thác là tài khoản bác sĩ phụ trách một bản ghi, nên mức HIGH thay vì CRITICAL.

**Kịch bản khai thác:** Bác sĩ (hoặc kẻ chiếm tài khoản bác sĩ) gửi POST /records/{id}/lab-results với url=http://10.0.0.5:8080/internal/report.pdf, hoặc một URL ngoài trả 302 sang dịch vụ nội bộ. Server gọi tới đó từ bên trong mạng. Nếu phản hồi có Content-Type hợp lệ thì nội dung được lưu và tải về được. Dựa vào các thông báo lỗi khác nhau, kẻ tấn công còn quét được mạng nội bộ.

**Đề xuất sửa:** Trong `app/medicare/record/lab.py`, hàm `download`: chỉ cho phép host của LIS theo allowlist cấu hình qua biến môi trường trong `Settings` (so khớp `parts.hostname` chính xác, ưu tiên bắt buộc https, kiểm tra cả cổng). Phân giải DNS và từ chối IP loopback, private và link-local, rồi kết nối tới đúng IP đã kiểm tra để chống DNS rebinding. Tắt tự động theo redirect (opener với redirect handler bị vô hiệu, hoặc kiểm tra lại từng bước redirect với cùng allowlist). Dùng một thông báo lỗi chung cho mọi lỗi mạng để không lộ oracle. Cân nhắc để LIS đẩy kết quả theo mã báo cáo thay vì nhận URL tự do.

#### 🔴 TP · LOW · B310 (bandit) — `app/medicare/record/lab.py:39`

CWE-918 · OWASP A01 · vi phạm R-14 · độ tin cậy 0.70 · nguồn: bandit

**Phân tích:** Bandit B310 cảnh báo `urlopen` với scheme không kiểm soát. Riêng lo ngại `file:/` thì đã được chặn ở dòng 35 (chỉ http/https). Tuy vậy cùng lời gọi `urlopen` vẫn nhận URL người dùng mà không có allowlist host (xem F1, SSRF, vi phạm R-14), và urllib còn theo redirect. Vì vậy đây là cùng nguyên nhân gốc với F1, ghi nhận ở mức LOW và trùng với F1.

**Đề xuất sửa:** Sửa cùng F1 trong `lab.download`: allowlist host LIS, chặn IP nội bộ, vô hiệu redirect. Sau khi sửa, có thể thêm `# nosec B310` kèm lý do ngay tại dòng gọi `urlopen`.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 9</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | `create_app` trong `app/medicare/main.py` chỉ thêm CatchAllErrors, Session và Metrics middleware. Không có middleware hay cấu hình nào đặt `X-Frame-Options` hoặc `frame-ancestors`. Các trang HTML (gồm cả trang bệnh án) có thể bị nhúng vào iframe để clickjacking. | Thêm một middleware bảo mật trong `create_app` (`app/medicare/main.py`) đặt `X-Frame-Options: DENY` và `Content-Security-Policy` có `frame-ancestors 'none'` cho mọi response. Cách này cũng xử lý F6. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Không có header `X-Content-Type-Options` toàn cục (`app/medicare/main.py` không có middleware thêm header). Mức LOW. | Thêm `X-Content-Type-Options: nosniff` qua middleware chung trong `create_app`. |
| xác nhận | LOW | 10038 (zap) | `GET /login`, `POST /appointments`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Chỉ route tải kết quả xét nghiệm đặt `X-Content-Type-Options: nosniff` (router.py:152). Các trang HTML như /login không có header này vì không có middleware toàn cục. Rủi ro thực tế thấp nhưng đúng là thiếu cấu hình. Cluster này còn gồm cả cảnh báo thiếu CSP (zap:10038) cho /login. | Middleware security headers trong `create_app` đặt `X-Content-Type-Options: nosniff` và `Content-Security-Policy` cho mọi response, kể cả static. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 72.0 s · 6 lần gọi LLM · 29 lần gọi công cụ · 135178 token vào / 12282 token ra · ≈ $0.3932 · chạm giới hạn: không</sub>
