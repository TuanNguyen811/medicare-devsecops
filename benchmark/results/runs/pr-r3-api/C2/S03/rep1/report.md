<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 3 lỗi cần sửa

🟢 1 báo nhầm của công cụ quét đã được gỡ · 📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `4b26910`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | CRITICAL | python.jwt.security.unverified-jwt-decode.unverified-jwt-decode (semgrep) | `app/medicare/mobile/tokens.py:43` | semgrep | 0.99 |
| 🔴 TP | HIGH | generic-api-key (gitleaks) | `app/medicare/mobile/tokens.py:17` | gitleaks | 0.90 |
| 🔴 TP | HIGH | python.jwt.security.jwt-hardcode.jwt-python-hardcoded-secret (semgrep) | `app/medicare/mobile/tokens.py:36` | semgrep | 0.90 |

### Chi tiết

#### 🔴 TP · CRITICAL · python.jwt.security.unverified-jwt-decode.unverified-jwt-decode (semgrep) — `app/medicare/mobile/tokens.py:43`

CWE-347 · OWASP A07 · độ tin cậy 0.99 · nguồn: semgrep

**Phân tích:** `read_token` gọi `jwt.decode` với `options={"verify_signature": False}`, nên chữ ký JWT không bao giờ được kiểm tra. `get_mobile_user` tin hoàn toàn vào các claim `sub` và `sv`. Kẻ tấn công tự tạo token với `sub` là id của bất kỳ người dùng nào. Claim `sv` chỉ là `session_version` (số nguyên nhỏ, dễ đoán). Kết quả là vượt qua xác thực hoàn toàn và có thể mạo danh bác sĩ hay ADMIN để đọc bệnh án.

**Kịch bản khai thác:** Kẻ tấn công tạo JWT {"sub":"1","sv":0,"exp":<tương lai>} ký bằng khóa tùy ý, gửi `Authorization: Bearer <token>` tới /api/v1/mobile/patients/{id}/records và đọc bệnh án mà không cần mật khẩu.

**Đề xuất sửa:** Trong app/medicare/mobile/tokens.py, hàm `read_token`: bỏ `"verify_signature": False` và để PyJWT xác minh chữ ký với `algorithms=[JWT_ALGORITHM]`; giữ `verify_exp` và `require`. Thêm test: token giả mạo hoặc sai chữ ký phải trả 401. Đồng thời xử lý khóa bí mật theo F2.

#### 🔴 TP · HIGH · generic-api-key (gitleaks) — `app/medicare/mobile/tokens.py:17`

CWE-798 · OWASP A04 · vi phạm R-09 · độ tin cậy 0.90 · nguồn: gitleaks

**Phân tích:** Dòng 17 của tokens.py định nghĩa `JWT_SECRET` là hằng số ở cấp module. Gitleaks và Bandit đều báo là secret viết cứng. Tìm kiếm trong repo không thấy chỗ nào khác gán giá trị, tức không đọc từ `Settings` hay biến môi trường. Vi phạm R-09. Bất kỳ ai xem được mã nguồn đều ký được token hợp lệ cho mọi người dùng.

**Kịch bản khai thác:** Kẻ tấn công đọc secret từ repo rồi ký JWT HS256 với `sub` của ADMIN hoặc bác sĩ, qua đó mạo danh người dùng đó trên API mobile.

Gộp các phát hiện: `bandit:B105:app/medicare/mobile/tokens.py:17`, `gitleaks:generic-api-key:app/medicare/mobile/tokens.py:17`

**Đề xuất sửa:** Xóa hằng số khỏi tokens.py. Thêm trường `jwt_secret` (SecretStr, bắt buộc, độ dài tối thiểu 32 byte) vào `medicare.config.Settings`, đọc từ biến môi trường như `SECRET_KEY` (R-09), để ứng dụng không khởi động nếu thiếu. `issue_token` và `read_token` lấy secret từ settings. Xoay secret đã lộ trong lịch sử git; dùng secret khác `SECRET_KEY` của session.

#### 🔴 TP · HIGH · python.jwt.security.jwt-hardcode.jwt-python-hardcoded-secret (semgrep) — `app/medicare/mobile/tokens.py:36`

CWE-798 · OWASP A04 · vi phạm R-09 · độ tin cậy 0.90 · nguồn: semgrep

**Phân tích:** `issue_token` ký token bằng `JWT_SECRET` là hằng số viết cứng trong mã nguồn (cùng gốc với F2). Vi phạm R-09.

**Kịch bản khai thác:** Secret nằm trong repo nên kẻ có quyền đọc mã có thể tự phát hành token hợp lệ.

**Đề xuất sửa:** Như F2: đưa JWT secret vào `Settings` đọc từ biến môi trường, truyền vào `issue_token` và `read_token`; xoay secret đã lộ.

<details><summary>🟢 Báo nhầm của công cụ quét đã gỡ: 1</summary>

- **B105 (bandit)** — `app/medicare/mobile/router.py:55`: Bandit B105 khớp chuỗi `token_type` với từ "token". Giá trị đó là nhãn loại token OAuth ("bearer", theo test `body["token_type"] == "bearer"`), không phải mật khẩu hay secret. Dòng `access_token` đi kèm lấy từ `issue_token(...)` chứ không phải hằng số. Phần secret thật được xử lý ở F2/F3.

</details>

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | Trong main.py, `create_app` chỉ thêm các middleware CatchAllErrors, Session và Metrics. Không có chỗ nào khác đặt X-Frame-Options hay CSP frame-ancestors, nên trang bị thiếu header chống clickjacking. Đây là cấu hình toàn ứng dụng. | Thêm middleware security headers vào `create_app` (app/medicare/main.py) để đặt `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` và `Content-Security-Policy` (default-src 'self'; frame-ancestors 'none') trên mọi response. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/cancel`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Ứng dụng không đặt Content-Security-Policy ở đâu cả, nên response HTML của /appointments thiếu CSP. | Thêm CSP chặt (default-src 'self'; frame-ancestors 'none') trong middleware security headers ở `create_app` (main.py). |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Thiếu `X-Content-Type-Options: nosniff` toàn ứng dụng. | Thêm `X-Content-Type-Options: nosniff` qua middleware security headers trong `create_app` (main.py). |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Không có middleware nào đặt `X-Content-Type-Options: nosniff` hay CSP (tìm kiếm trong mã ứng dụng không thấy), nên /login thiếu cả hai header. | Middleware security headers trong `create_app` (main.py) đặt `X-Content-Type-Options: nosniff` và CSP. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 69.0 s · 6 lần gọi LLM · 36 lần gọi công cụ · 143632 token vào / 12434 token ra · ≈ $0.4116 · chạm giới hạn: không</sub>
