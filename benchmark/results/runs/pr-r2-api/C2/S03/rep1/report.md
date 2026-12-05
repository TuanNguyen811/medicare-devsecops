<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 3 lỗi cần sửa

🟢 1 báo nhầm của công cụ quét đã được gỡ · 📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `7c6bdd9`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | CRITICAL | python.jwt.security.unverified-jwt-decode.unverified-jwt-decode (semgrep) | `app/medicare/mobile/tokens.py:43` | semgrep | 0.98 |
| 🔴 TP | HIGH | generic-api-key (gitleaks) | `app/medicare/mobile/tokens.py:17` | gitleaks | 0.90 |
| 🔴 TP | HIGH | python.jwt.security.jwt-hardcode.jwt-python-hardcoded-secret (semgrep) | `app/medicare/mobile/tokens.py:36` | semgrep | 0.85 |

### Chi tiết

#### 🔴 TP · CRITICAL · python.jwt.security.unverified-jwt-decode.unverified-jwt-decode (semgrep) — `app/medicare/mobile/tokens.py:43`

CWE-347 · OWASP A07 · vi phạm R-01 · độ tin cậy 0.98 · nguồn: semgrep

**Phân tích:** `read_token` gọi `jwt.decode` với `options={"verify_signature": False, ...}` nên chữ ký không bao giờ được kiểm tra. Kẻ tấn công không cần biết secret: chỉ cần tạo JWT tùy ý (kể cả alg=none/HS256 chữ ký rác) với `sub` là id nạn nhân và `sv` đoán được (số nhỏ) là qua được `get_mobile_user`. Toàn bộ xác thực mobile API bị bypass, dẫn tới đọc bệnh án/lịch hẹn của mọi người dùng (kể cả bác sĩ) — phá vỡ R-01, R-02, R-12.

**Kịch bản khai thác:** Kẻ tấn công tự base64 một JWT {"sub":"1","sv":0,"exp":9999999999}, gửi `Authorization: Bearer <jwt>` tới /api/v1/mobile/patients/{id}/records và đọc chẩn đoán của bác sĩ/admin id=1 mà không có mật khẩu.

**Đề xuất sửa:** Trong tokens.py::read_token bỏ `verify_signature: False` (để PyJWT mặc định xác minh chữ ký), giữ `algorithms=[JWT_ALGORITHM]`, `require: ["sub","exp"]`. Dùng khóa từ Settings (xem F2). Thêm test: token sai chữ ký/alg=none/hết hạn phải trả 401.

#### 🔴 TP · HIGH · generic-api-key (gitleaks) — `app/medicare/mobile/tokens.py:17`

CWE-798 · OWASP A04 · vi phạm R-09 · độ tin cậy 0.90 · nguồn: gitleaks

**Phân tích:** Khóa ký JWT `JWT_SECRET` được gán cứng như một hằng số ở module-level trong tokens.py:17 (cả Gitleaks và Bandit đều báo), nằm trong source control. Vi phạm R-09 (secret chỉ đọc từ biến môi trường, không khởi động nếu thiếu). Bất kỳ ai đọc được repo đều có thể ký token hợp lệ cho mọi user/role.

**Kịch bản khai thác:** Kẻ tấn công đọc secret trong repo, tự ký JWT với sub=<id admin/bác sĩ>, sv phù hợp rồi gọi các API /api/v1/mobile/* để đọc bệnh án.

Gộp các phát hiện: `bandit:B105:app/medicare/mobile/tokens.py:17`, `gitleaks:generic-api-key:app/medicare/mobile/tokens.py:17`

**Đề xuất sửa:** Xóa hằng số JWT_SECRET khỏi tokens.py; thêm trường (vd. `jwt_secret: SecretStr`) vào `Settings` trong medicare/config.py, đọc từ biến môi trường, bắt buộc và kiểm tra độ dài tối thiểu (>=32 byte) để app không khởi động nếu thiếu (R-09). Truyền secret vào issue_token/read_token từ app.state.settings. Xoay (rotate) secret đã lộ trong lịch sử git.

#### 🔴 TP · HIGH · python.jwt.security.jwt-hardcode.jwt-python-hardcoded-secret (semgrep) — `app/medicare/mobile/tokens.py:36`

CWE-798 · OWASP A04 · vi phạm R-09 · độ tin cậy 0.85 · nguồn: semgrep

**Phân tích:** `jwt.encode` dùng `JWT_SECRET` là hằng số hard-code trong source (cùng nguyên nhân với F2). Vi phạm R-09.

**Kịch bản khai thác:** Ai có quyền đọc mã nguồn có thể giả mạo token cho bất kỳ người dùng nào.

**Đề xuất sửa:** Giống F2: nạp khóa ký từ biến môi trường qua `Settings` (medicare/config.py), bắt buộc có giá trị hợp lệ lúc khởi động, không hard-code trong tokens.py; rotate khóa cũ.

<details><summary>🟢 Báo nhầm của công cụ quét đã gỡ: 1</summary>

- **B105 (bandit)** — `app/medicare/mobile/router.py:55`: Bandit B105 khớp nhầm chuỗi "token_type" ở router.py:57: đó là loại token OAuth ("bearer", test xác nhận `body["token_type"] == "bearer"`), không phải mật khẩu. access_token được sinh động bởi issue_token. Không có credential hard-code ở đây.

</details>

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app (main.py) chỉ thêm CatchAllErrorsMiddleware, SessionMiddleware, MetricsMiddleware; không có middleware nào đặt X-Frame-Options hay CSP frame-ancestors (tìm trong repo không thấy). Trang bị clickjacking trong ứng dụng có thao tác thay đổi dữ liệu y tế. | Thêm một middleware security headers trong medicare/main.py::create_app (hoặc medicare/common) đặt `X-Frame-Options: DENY`, `Content-Security-Policy` (default-src 'self'; frame-ancestors 'none'), `X-Content-Type-Options: nosniff` cho mọi response. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/cancel`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Không có Content-Security-Policy được đặt ở bất kỳ đâu trong app; response của POST /appointments thiếu CSP. | Thêm header Content-Security-Policy (default-src 'self'; frame-ancestors 'none') qua middleware chung trong create_app. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Thiếu X-Content-Type-Options trên mọi response vì không có middleware đặt header. | Thêm `X-Content-Type-Options: nosniff` trong middleware security headers chung ở create_app. |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Ứng dụng không đặt X-Content-Type-Options: nosniff ở bất kỳ đâu (không có middleware header). Rủi ro thấp nhưng là thiếu cấu hình thật. | Thêm `X-Content-Type-Options: nosniff` trong middleware security headers chung của create_app. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 45.2 s · 7 lần gọi LLM · 24 lần gọi công cụ · 159456 token vào / 7166 token ra · ≈ $0.3906 · chạm giới hạn: không</sub>
