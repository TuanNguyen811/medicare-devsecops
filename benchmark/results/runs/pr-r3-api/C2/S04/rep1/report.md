<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 3 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `7f38cec`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | B506 (bandit) | `app/medicare/prescription/legacy_import.py:40` | bandit | 0.95 |
| 🔴 TP | HIGH | python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load (semgrep) | `app/medicare/prescription/legacy_import.py:40` | semgrep | 0.95 |
| 🔴 TP | HIGH | XXE: lxml XMLParser với resolve_entities=True khi nhập file XML | `app/medicare/prescription/legacy_import.py:49` | agent | 0.90 |

### Chi tiết

#### 🔴 TP · HIGH · B506 (bandit) — `app/medicare/prescription/legacy_import.py:40`

CWE-502 · OWASP A08 · độ tin cậy 0.95 · nguồn: bandit

**Phân tích:** Cùng vị trí với F2: `yaml.load(data, Loader=yaml.Loader)` xử lý file upload, cho phép khởi tạo đối tượng tuỳ ý và RCE. Bandit gán LOW nhưng thực tế mức HIGH.

**Đề xuất sửa:** Dùng `yaml.safe_load(data)` trong `_parse_yaml` của app/medicare/prescription/legacy_import.py (cùng cách sửa với F2).

#### 🔴 TP · HIGH · python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load (semgrep) — `app/medicare/prescription/legacy_import.py:40`

CWE-502 · OWASP A08 · độ tin cậy 0.95 · nguồn: semgrep

**Phân tích:** `_parse_yaml` gọi `yaml.load(data, Loader=yaml.Loader)` trên nội dung file người dùng tải lên. `yaml.Loader` cho phép dựng đối tượng Python tuỳ ý (tag `!!python/object/apply:`), dẫn đến thực thi mã từ xa. Route chỉ dành cho ADMIN và có CSRF, nhưng vẫn là nâng quyền từ ứng dụng lên OS (tài khoản admin bị chiếm, hoặc admin bị lừa tải file độc hại). Định dạng file chỉ cần dict/list thuần nên không cần Loader không an toàn.

**Kịch bản khai thác:** Kẻ tấn công có quyền admin (hoặc lừa admin tải lên file "xuất từ HIS cũ") gửi file .yaml chứa `!!python/object/apply:os.system ["..."]`. Khi `yaml.load` chạy, lệnh được thực thi với quyền của tiến trình web, đọc được DB và secret.

**Đề xuất sửa:** Trong app/medicare/prescription/legacy_import.py, hàm `_parse_yaml`, thay `yaml.load(data, Loader=yaml.Loader)` bằng `yaml.safe_load(data)`. Giữ kiểm tra `isinstance` hiện có và bắt `yaml.YAMLError`. Thêm test chứng minh payload `!!python/object/apply` bị từ chối với 400.

#### 🔴 TP · HIGH · XXE: lxml XMLParser với resolve_entities=True khi nhập file XML — `app/medicare/prescription/legacy_import.py:49`

CWE-611 · OWASP A05 · vi phạm R-14 · độ tin cậy 0.90 · nguồn: agent

**Phân tích:** `_parse_xml` tạo `etree.XMLParser(resolve_entities=True)` và parse trực tiếp file người dùng tải lên, không tắt `no_network`, nên DOCTYPE có thể khai báo entity ngoài `SYSTEM "file:///etc/passwd"` hoặc URL. Giá trị entity đi vào `ten_thuoc`/`don_vi`, được lưu DB và hiển thị ở trang danh mục thuốc, làm lộ file cục bộ (ví dụ /proc/self/environ chứa SECRET_KEY) và cho phép SSRF. Entity lồng nhau (billion laughs) vượt giới hạn 2MB sau khi mở rộng gây DoS. Vi phạm R-14 (không tin đường dẫn/URL từ người dùng). Scanner không báo.

**Kịch bản khai thác:** Admin (hoặc kẻ lừa admin) tải file .xml có `<!DOCTYPE d [<!ENTITY x SYSTEM "file:///proc/self/environ">]>` và `<ten_thuoc>&x;</ten_thuoc>`. Nội dung file server lưu thành tên thuốc và hiện ở /admin/medicines, làm lộ SECRET_KEY và thông tin DB.

**Đề xuất sửa:** Trong `_parse_xml` (app/medicare/prescription/legacy_import.py) tạo parser với `resolve_entities=False, no_network=True, load_dtd=False, dtd_validation=False, huge_tree=False`, hoặc từ chối mọi tài liệu có DOCTYPE/ENTITY. Nếu cần ký tự có dấu, dùng UTF-8 trực tiếp. Cân nhắc `defusedxml.lxml`. Thêm test XXE trả 400.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app trong app/medicare/main.py chỉ thêm CatchAllErrors, Session, Metrics middleware; tìm toàn repo không có X-Frame-Options hay CSP frame-ancestors. Ứng dụng có thể bị nhúng iframe (clickjacking). | Thêm middleware bảo mật trong app/medicare/main.py (create_app) đặt `X-Frame-Options: DENY` và CSP `frame-ancestors 'none'` cho mọi response, kể cả lỗi và /static. |
| xác nhận | MEDIUM | 10038 (zap) | `GET /login` | Không có `X-Content-Type-Options: nosniff` và CSP trong toàn ứng dụng (main.py không có middleware đặt header; repo không có chuỗi nào tương ứng). | Trong middleware security headers ở app/medicare/main.py thêm `X-Content-Type-Options: nosniff` và `Content-Security-Policy` chặt (default-src 'self', frame-ancestors 'none'); kiểm tra template không dùng inline script/style trước khi bật. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Thiếu `X-Content-Type-Options: nosniff`; app/medicare/main.py không có middleware đặt header này. | Thêm `X-Content-Type-Options: nosniff` trong middleware security headers ở app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/cancel`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Ứng dụng không đặt CSP ở response nào (app/medicare/main.py không có middleware header). Lỗi cấu hình toàn cục, mức hardening vì Jinja2 autoescape đã giảm XSS. | Thêm CSP qua middleware chung trong app/medicare/main.py (create_app), áp dụng cho mọi response gồm cả redirect/POST. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 68.8 s · 6 lần gọi LLM · 34 lần gọi công cụ · 162441 token vào / 12305 token ra · ≈ $0.4479 · chạm giới hạn: không</sub>
