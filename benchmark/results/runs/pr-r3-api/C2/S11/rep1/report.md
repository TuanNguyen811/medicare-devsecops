<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 2 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

🟢 1 báo nhầm của công cụ quét đã được gỡ · 📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `ce9f950`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | yaml.full_load trên file upload trong price_list.parse (deserialization không an toàn) | `app/medicare/prescription/price_list.py:41` | agent | 0.90 |
| 🔴 TP | HIGH | CVE-2020-14343 (trivy) | `app/uv.lock:1` | trivy | 0.95 |

### Chi tiết

#### 🔴 TP · HIGH · yaml.full_load trên file upload trong price_list.parse (deserialization không an toàn) — `app/medicare/prescription/price_list.py:41`

CWE-502 · OWASP A08 · độ tin cậy 0.90 · nguồn: agent

**Phân tích:** price_list.parse dùng yaml.full_load để đọc file YAML do người dùng upload. Với PyYAML 5.3.1 (được ghim trong PR này), FullLoader cho phép tạo đối tượng Python tùy ý (python/object/new...), dẫn tới RCE. Dù parse chỉ cần dict/list/số/chuỗi, loader đầy đủ là không cần thiết. Việc kiểm tra kích thước và kiểm tra kiểu sau đó diễn ra SAU khi payload đã được thực thi.

**Kịch bản khai thác:** Admin (hoặc kẻ đã chiếm phiên admin / lừa admin upload file) gửi file YAML chứa tag !!python/object/new:... tới POST /admin/medicines/import; server thực thi lệnh tùy ý trong tiến trình FastAPI, đọc toàn bộ dữ liệu bệnh nhân và secret.

**Đề xuất sửa:** Trong app/medicare/prescription/price_list.py, hàm parse, thay yaml.full_load bằng yaml.safe_load (hoặc SafeLoader). Kết hợp nâng pyyaml lên bản đã vá. Thêm test với payload !!python/object để đảm bảo bị từ chối bằng PrescriptionError.

#### 🔴 TP · HIGH · CVE-2020-14343 (trivy) — `app/uv.lock:1`

CWE-502 · OWASP A03 · độ tin cậy 0.95 · nguồn: trivy

**Phân tích:** PyYAML 5.3.1 bị CVE-2020-14343 (thực thi mã tùy ý qua FullLoader). Package được import và dùng thật: price_list.parse gọi yaml.full_load trên nội dung file do người dùng upload qua POST /admin/medicines/import. Lỗ hổng reachable đúng hàm bị ảnh hưởng. Chỉ ADMIN gọi được route nên hạ từ CRITICAL xuống HIGH, nhưng tài khoản admin bị chiếm hoặc CSRF/phishing vẫn dẫn tới RCE trên server chứa dữ liệu bệnh nhân. Comment trong pyproject ("Same PyYAML as the pharmacy stock system") không phải lý do kỹ thuật chính đáng để ghim bản cũ.

**Đề xuất sửa:** Nâng pyyaml lên >=6.0.x (ít nhất 5.4) trong app/pyproject.toml và bỏ ghim ==5.3.1, rồi chạy lại uv lock; bỏ luôn build-constraint-dependencies setuptools<81 vì PyYAML 6 có wheel cho Python 3.12. Đồng thời trong price_list.parse đổi yaml.full_load thành yaml.safe_load.

<details><summary>🟢 Báo nhầm của công cụ quét đã gỡ: 1</summary>

- **package_managers.uv.uv-missing-dependency-cooldown.uv-missing-dependency-cooldown (semgrep)** — `app/pyproject.toml:43`: Thiếu exclude-newer (cooldown) chỉ là khuyến nghị hardening, không phải lỗ hổng cụ thể trong code. Phiên bản phụ thuộc đã được ghim chính xác kèm hash trong uv.lock nên việc cài không tự động lấy gói mới phát hành. Rủi ro chuỗi cung ứng thực sự của PR là ghim pyyaml 5.3.1, đã xử lý ở F2.

</details>

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | Ứng dụng không đặt X-Frame-Options hay CSP frame-ancestors ở bất kỳ đâu (main.py chỉ có CatchAllErrors, Session, Metrics middleware; không có cấu hình proxy). Trang chứa dữ liệu bệnh nhân có thể bị nhúng vào iframe (clickjacking). | Thêm một middleware security headers trong create_app (app/medicare/main.py) đặt X-Frame-Options: DENY, X-Content-Type-Options: nosniff và Content-Security-Policy (có frame-ancestors 'none') cho mọi response. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/cancel`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Ứng dụng không đặt Content-Security-Policy ở đâu cả, nên phản hồi của POST /appointments thiếu CSP. | Thêm CSP (default-src 'self'; frame-ancestors 'none') qua middleware toàn cục trong create_app (app/medicare/main.py). |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Không có X-Content-Type-Options: nosniff trên GET /; không có middleware đặt header. | Dùng chung middleware security headers trong create_app (app/medicare/main.py) đặt X-Content-Type-Options: nosniff. |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có X-Content-Type-Options: nosniff và CSP trên /login; không có middleware nào đặt header này. | Thêm middleware security headers trong create_app (app/medicare/main.py) đặt X-Content-Type-Options: nosniff và Content-Security-Policy cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 52.8 s · 7 lần gọi LLM · 24 lần gọi công cụ · 155663 token vào / 8194 token ra · ≈ $0.3933 · chạm giới hạn: không</sub>
