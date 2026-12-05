<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 3 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `a26b071`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | CRITICAL | B506 (bandit) | `app/medicare/prescription/legacy_import.py:40` | bandit | 0.95 |
| 🔴 TP | CRITICAL | python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load (semgrep) | `app/medicare/prescription/legacy_import.py:40` | semgrep | 0.97 |
| 🔴 TP | HIGH | XXE trong nhập danh mục thuốc XML: resolve_entities=True | `app/medicare/prescription/legacy_import.py:49` | agent | 0.92 |

### Chi tiết

#### 🔴 TP · CRITICAL · B506 (bandit) — `app/medicare/prescription/legacy_import.py:40`

CWE-502 · OWASP A08 · độ tin cậy 0.95 · nguồn: bandit

**Phân tích:** Cùng vị trí với F2: `yaml.load` với `yaml.Loader` trên dữ liệu file upload cho phép khởi tạo đối tượng tùy ý (RCE). Bandit gán mức LOW/CWE-20 nhưng thực tế là deserialization không an toàn (CWE-502) với dữ liệu không tin cậy.

**Kịch bản khai thác:** Upload file YAML có tag `!!python/object/apply:os.system` để chạy lệnh trên server.

**Đề xuất sửa:** Dùng `yaml.safe_load(data)` trong `_parse_yaml` của app/medicare/prescription/legacy_import.py (cùng sửa với F2).

#### 🔴 TP · CRITICAL · python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load (semgrep) — `app/medicare/prescription/legacy_import.py:40`

CWE-502 · OWASP A08 · độ tin cậy 0.97 · nguồn: semgrep

**Phân tích:** `yaml.load(data, Loader=yaml.Loader)` trong `_parse_yaml` dùng loader không an toàn, cho phép tạo đối tượng Python tùy ý (tag `!!python/object/apply:os.system`) từ file do người dùng tải lên. Dữ liệu `data` đến trực tiếp từ `file.file.read(...)` ở route `POST /admin/medicines/import`. Dù route chỉ dành cho ADMIN, đây vẫn là RCE trên server nếu tài khoản admin bị chiếm hoặc bị CSRF/social-engineering (admin tải file "xuất từ HIS cũ"). Không có kiểm tra nào trước khi load.

**Kịch bản khai thác:** Kẻ tấn công (hoặc admin bị lừa) tải lên file .yaml chứa `!!python/object/apply:subprocess.check_output [["sh","-c","..."]]`. Server deserialize và chạy lệnh tùy ý với quyền của tiến trình ứng dụng, đọc được toàn bộ DB bệnh nhân và SECRET_KEY.

**Đề xuất sửa:** Trong `_parse_yaml` (app/medicare/prescription/legacy_import.py) thay `yaml.load(..., Loader=yaml.Loader)` bằng `yaml.safe_load(data)`. Giữ nguyên kiểm tra kiểu `isinstance(rows, list)` phía sau; thêm test với payload `!!python/object/apply` phải trả 400.

#### 🔴 TP · HIGH · XXE trong nhập danh mục thuốc XML: resolve_entities=True — `app/medicare/prescription/legacy_import.py:49`

CWE-611 · OWASP A02 · vi phạm R-14 · độ tin cậy 0.92 · nguồn: agent

**Phân tích:** `_parse_xml` tạo `etree.XMLParser(resolve_entities=True)` rồi parse file do người dùng upload. Cho phép khai báo external entity trong DOCTYPE (`<!ENTITY x SYSTEM "file:///etc/passwd">`). Giá trị entity được đưa vào `ten_thuoc`/`don_vi` rồi lưu DB qua `add_medicine` và hiển thị ở trang danh mục thuốc hoặc trong thông báo lỗi ("Dòng n ..."), nên đọc được file cục bộ (SECRET_KEY, biến môi trường qua /proc/self/environ, cấu hình DB). Cũng có thể gây SSRF/DoS (entity expansion). Comment "entities declared in DOCTYPE" chỉ là lý do biện minh, không phải kiểm soát an toàn.

**Kịch bản khai thác:** Admin (hoặc kẻ chiếm tài khoản admin) tải lên file .xml có `<!DOCTYPE d [<!ENTITY x SYSTEM "file:///proc/self/environ">]>` và `<ten_thuoc>&x;</ten_thuoc>`. Nội dung file được lưu thành tên thuốc và hiển thị trong danh mục, làm lộ secret của server.

**Đề xuất sửa:** Trong `_parse_xml` (app/medicare/prescription/legacy_import.py) tạo parser với `resolve_entities=False, no_network=True, load_dtd=False, dtd_validation=False, huge_tree=False`, và từ chối tài liệu có DOCTYPE/entity (kiểm tra `root.getroottree().docinfo.doctype` hoặc dùng thư viện `defusedxml.lxml`). Nếu cần ký tự có dấu, dùng UTF-8 trực tiếp thay vì entity. Thêm test XXE phải trả 400.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | Tìm trong app/medicare và các file cấu hình không có middleware hay cấu hình nào đặt X-Frame-Options/CSP frame-ancestors; main.py chỉ có CatchAllErrors, Session, Metrics. Ứng dụng có thể bị nhúng iframe (clickjacking), nguy hiểm với các thao tác của admin/lễ tân. | Thêm middleware security headers trong create_app (app/medicare/main.py) đặt `X-Frame-Options: DENY` và CSP `frame-ancestors 'none'` cho mọi response. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Không có middleware đặt `X-Content-Type-Options: nosniff`; main.py chỉ có CatchAllErrors, Session, Metrics. | Thêm `X-Content-Type-Options: nosniff` trong middleware security headers ở app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login`, `POST /appointments`, `POST /appointments/{appointment_id}/cancel`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Không có middleware nào đặt `X-Content-Type-Options: nosniff`; /login thiếu header này. Rủi ro thấp nhưng là cấu hình thiếu thực sự. | Thêm `X-Content-Type-Options: nosniff` trong middleware security headers ở app/medicare/main.py. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 43.3 s · 5 lần gọi LLM · 21 lần gọi công cụ · 141535 token vào / 7022 token ra · ≈ $0.3533 · chạm giới hạn: không</sub>
