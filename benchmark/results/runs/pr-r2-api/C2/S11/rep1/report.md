<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 3 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `2acf33e`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | CRITICAL | CVE-2020-14343 (trivy) | `app/uv.lock:1` | trivy | 0.95 |
| 🔴 TP | HIGH | Giải tuần tự không an toàn: yaml.full_load trên file bảng giá do người dùng upload | `app/medicare/prescription/price_list.py:41` | agent | 0.90 |
| 🔴 TP | LOW | package_managers.uv.uv-missing-dependency-cooldown.uv-missing-dependency-cooldown (semgrep) | `app/pyproject.toml:43` | semgrep | 0.60 |

### Chi tiết

#### 🔴 TP · CRITICAL · CVE-2020-14343 (trivy) — `app/uv.lock:1`

CWE-502 · OWASP A03 · độ tin cậy 0.95 · nguồn: trivy

**Phân tích:** PyYAML 5.3.1 bị CVE-2020-14343 (full_load cho phép thực thi mã tuỳ ý qua tag python/object/new). Đường code lỗi có thể đến được: price_list.parse() gọi yaml.full_load(content) trên nội dung file do người dùng upload qua POST /admin/medicines/import. Route chỉ dành cho admin_user nhưng tài khoản ADMIN bị chiếm, hoặc file bảng giá bị giả mạo từ nhà cung cấp, vẫn dẫn tới RCE trên server chứa dữ liệu bệnh nhân. PR còn cố tình ghim phiên bản cũ (==5.3.1) và hạ ràng buộc setuptools để build được, nên là hạ cấp có chủ đích.

**Kịch bản khai thác:** Kẻ tấn công có tài khoản ADMIN (hoặc lừa admin nhập file "bảng giá nhà cung cấp") upload file YAML chứa payload `!!python/object/new:...` ; yaml.full_load của 5.3.1 thực thi lệnh hệ thống trên server ứng dụng, đọc được toàn bộ CSDL và SECRET_KEY.

**Đề xuất sửa:** Trong app/pyproject.toml bỏ ghim `pyyaml==5.3.1`, dùng `pyyaml>=6.0.3` (có wheel cho Python 3.12, nên cũng bỏ được build-constraint-dependencies cho setuptools) rồi chạy lại `uv lock`. Đồng thời trong price_list.parse() thay yaml.full_load bằng yaml.safe_load; safe_load vẫn đọc được ngày/số/chuỗi của định dạng bảng giá. Không cần giữ cùng phiên bản PyYAML với hệ thống kho thuốc.

#### 🔴 TP · HIGH · Giải tuần tự không an toàn: yaml.full_load trên file bảng giá do người dùng upload — `app/medicare/prescription/price_list.py:41`

CWE-502 · OWASP A08 · độ tin cậy 0.90 · nguồn: agent

**Phân tích:** price_list.parse() dùng yaml.full_load cho nội dung file upload. Với PyYAML 5.3.1 hàm này không an toàn (thực thi mã qua tag python/*); kể cả với bản mới, full_load rộng hơn mức cần thiết vì định dạng bảng giá chỉ cần kiểu dữ liệu đơn giản. Chỉ ADMIN truy cập được route, nhưng nguồn file là bên thứ ba (nhà cung cấp). Ngoài ra không có giới hạn alias/độ sâu: file 1 MB với anchor lồng nhau (billion laughs) có thể làm cạn bộ nhớ.

**Kịch bản khai thác:** File YAML chứa `!!python/object/new:subprocess.Popen` được nhập qua /admin/medicines/import dẫn tới thực thi lệnh trên server.

**Đề xuất sửa:** Trong price_list.parse() dùng yaml.safe_load thay cho yaml.full_load; cân nhắc từ chối tài liệu có alias/anchor. Nâng PyYAML lên >=6.0.3 trong app/pyproject.toml.

#### 🔴 TP · LOW · package_managers.uv.uv-missing-dependency-cooldown.uv-missing-dependency-cooldown (semgrep) — `app/pyproject.toml:43`

CWE-829 · OWASP A03 · độ tin cậy 0.60 · nguồn: semgrep

**Phân tích:** PR thêm khối [tool.uv] nhưng không đặt exclude-newer (cooldown), nên uv có thể resolve gói vừa phát hành. Đây là hardening chuỗi cung ứng, rủi ro thấp vì uv.lock ghim phiên bản và băm; vẫn nên cấu hình khi khối [tool.uv] đã được thêm. Lưu ý khối này còn ràng buộc build setuptools<81 chỉ để build PyYAML cũ từ source (giảm an toàn chuỗi cung ứng).

**Đề xuất sửa:** Trong app/pyproject.toml, mục [tool.uv], thêm `exclude-newer` theo cooldown (ví dụ 7 ngày) và bỏ `build-constraint-dependencies` sau khi nâng PyYAML lên bản có wheel (>=6.0.3), để không phải build từ source.

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app() chỉ thêm CatchAllErrors, Session, Metrics middleware; không có middleware hay cấu hình proxy nào đặt X-Frame-Options hoặc CSP frame-ancestors, nên mọi trang HTML (kể cả form thao tác dữ liệu) có thể bị nhúng iframe (clickjacking). | Trong app/medicare/main.py (create_app) thêm một middleware security headers đặt cho mọi response: X-Frame-Options: DENY, X-Content-Type-Options: nosniff và Content-Security-Policy (default-src 'self'; frame-ancestors 'none'). Một middleware dùng chung xử lý được F3–F12. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/cancel`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Ứng dụng không đặt Content-Security-Policy ở bất kỳ đâu (không middleware, không cấu hình proxy trong repo), nên không có lớp giảm thiểu XSS/clickjacking. | Trong middleware security headers chung ở app/medicare/main.py đặt Content-Security-Policy chặt (default-src 'self'; frame-ancestors 'none') cho mọi response. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Thiếu X-Content-Type-Options: nosniff vì không có middleware đặt header. | Thêm X-Content-Type-Options: nosniff qua middleware chung trong app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có nơi nào trong app đặt X-Content-Type-Options: nosniff (và CSP), nên /login thiếu các header này. Rủi ro thực tế thấp nhưng là cấu hình thiếu. | Trong middleware security headers chung ở app/medicare/main.py thêm X-Content-Type-Options: nosniff và Content-Security-Policy. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 53.8 s · 8 lần gọi LLM · 25 lần gọi công cụ · 221648 token vào / 8430 token ra · ≈ $0.5276 · chạm giới hạn: không</sub>
