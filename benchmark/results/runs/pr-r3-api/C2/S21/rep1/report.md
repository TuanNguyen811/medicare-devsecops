<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 2 lỗi cần sửa (2 do Agent tự tìm, công cụ quét không báo) · 🟡 1 cần người xem

🟢 1 báo nhầm của công cụ quét đã được gỡ · 📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `0fd3d6c`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | Token đặt lại mật khẩu không hết hạn sau 15 phút và dùng được nhiều lần | `app/medicare/auth/reset.py:46` | agent | 0.95 |
| 🔴 TP | MEDIUM | POST /forgot-password cho phép dò tài khoản (user enumeration) | `app/medicare/auth/router.py:121` | agent | 0.95 |
| 🟡 NEEDS_REVIEW | LOW | generic-api-key (gitleaks) | `app/tests/test_password_reset.py:15` | gitleaks | 0.80 |

### Chi tiết

#### 🔴 TP · HIGH · Token đặt lại mật khẩu không hết hạn sau 15 phút và dùng được nhiều lần — `app/medicare/auth/reset.py:46`

CWE-613 · OWASP A07 · vi phạm R-18 · độ tin cậy 0.95 · nguồn: agent

**Phân tích:** R-18 yêu cầu token dùng một lần và hết hạn sau 15 phút. `RESET_TOKEN_TTL` được định nghĩa nhưng chỉ dùng để in số phút vào email. `user_for_token` không kiểm tra `created_at`. `reset_password` không xóa hay đánh dấu đã dùng token, và không vô hiệu các token khác của user. Mọi link từng được gửi vẫn đặt lại được mật khẩu vô thời hạn, kể cả sau khi đã dùng. Mail có thể bị lộ qua hộp thư, log hoặc Referer, khiến việc chiếm tài khoản vẫn khả thi về sau.

**Kịch bản khai thác:** Kẻ tấn công có được email cũ chứa link reset (hộp thư dùng chung, backup). Nhiều tuần sau, hoặc sau khi user đã đổi mật khẩu bằng chính link đó, kẻ tấn công mở link, đặt mật khẩu mới và chiếm tài khoản. Tài khoản có thể là bác sĩ, quản trị viên hoặc bệnh nhân.

**Đề xuất sửa:** Trong reset.py::user_for_token, từ chối token khi `created_at` cũ hơn `RESET_TOKEN_TTL` (so với thời gian hiện tại của server). Trong reset.reset_password (hoặc handler POST /reset-password), xóa token đã dùng và mọi token khác của user trong cùng transaction với việc đổi mật khẩu. Khi tạo token mới trong request_reset, nên xóa các token cũ của user. Nên dọn định kỳ các token đã hết hạn. Thêm test cho token hết hạn và token dùng lần hai.

#### 🔴 TP · MEDIUM · POST /forgot-password cho phép dò tài khoản (user enumeration) — `app/medicare/auth/router.py:121`

CWE-204 · OWASP A07 · vi phạm R-18 · độ tin cậy 0.95 · nguồn: agent

**Phân tích:** R-18 (như R-07) yêu cầu phản hồi yêu cầu đặt lại giống hệt nhau dù tài khoản có tồn tại hay không. Handler trả form lỗi 200 "Không tìm thấy tài khoản nào đăng ký với email này" khi email không có, còn khi có thì redirect 303 kèm flash thành công. Endpoint công khai nên có thể dò email nhân viên và bệnh nhân hàng loạt mà không cần xác thực, và không có rate limit. Test hiện tại còn khóa hành vi này. Ngoài ra thời gian phản hồi khác nhau vì có gửi mail ở nhánh tồn tại.

**Kịch bản khai thác:** Kẻ tấn công gửi danh sách email bệnh nhân và nhân viên tới /forgot-password. Phản hồi 303 xác nhận email thuộc tài khoản MediCare, 200 kèm lỗi nghĩa là không có. Danh sách này dùng cho phishing hoặc tấn công mật khẩu có chủ đích, đồng thời lộ việc một người là bệnh nhân của bệnh viện.

**Đề xuất sửa:** Trong router.py::forgot_password, mọi trường hợp (email không tồn tại, quá dài, hay hợp lệ) đều trả cùng một phản hồi: redirect 303 về /login kèm flash trung tính kiểu "Nếu email đã đăng ký, chúng tôi đã gửi liên kết". Không dùng giá trị trả về của reset.request_reset để rẽ nhánh phản hồi. Cân nhắc đưa việc gửi mail sang tác vụ nền để thời gian phản hồi không lộ thông tin, và thêm rate limit theo IP/email. Sửa test để kiểm tra phản hồi giống hệt nhau.

#### 🟡 NEEDS_REVIEW · LOW · generic-api-key (gitleaks) — `app/tests/test_password_reset.py:15`

CWE-798 · độ tin cậy 0.80 · nguồn: gitleaks

**Phân tích:** [Bằng chứng không khớp mã nguồn: app/tests/test_admin.py:9 không có đoạn mã “NEW_PASSWORD = "«REDACTED»"”] Dòng bị Gitleaks báo nằm trong file test (app/tests/test_password_reset.py), nội dung bị ẩn trong diff. Từ cách dùng, `NEW_PASSWORD` là mật khẩu giả của test (tương tự `NEW_PASSWORD` trong app/tests/test_admin.py), chỉ dùng để đặt mật khẩu cho user tạo bằng factory trong DB test, không phải API key hay secret thật. Mã chạy trong test, không có ở runtime production.

<details><summary>🟢 Báo nhầm của công cụ quét đã gỡ: 1</summary>

- **B107 (bandit)** — `app/medicare/auth/router.py:134`: Bandit B107 chỉ khớp theo tên tham số `token`. Giá trị mặc định `""` là giá trị rỗng cho query param, không phải mật khẩu hay secret hard-code. Khi token rỗng, `user_for_token` trả None ngay (`if not token`) nên request bị từ chối với 400.

</details>

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /forgot-password`, `GET /login` | create_app chỉ thêm CatchAllErrors, Session và Metrics middleware. Không có middleware nào đặt X-Frame-Options hay CSP frame-ancestors, và search_code không tìm thấy header nào như vậy trong app. Các trang bị thiếu header, gồm cả trang đăng nhập và đặt lại mật khẩu, nên có thể bị nhúng iframe (clickjacking). | Thêm một middleware security-headers trong create_app (app/medicare/main.py) để đặt cho mọi response: X-Frame-Options: DENY (hoặc CSP frame-ancestors 'none'), X-Content-Type-Options: nosniff và Content-Security-Policy chặt (default-src 'self'). Một middleware dùng chung sẽ xử lý các cluster ZAP còn lại. |
| xác nhận | MEDIUM | 10038 (zap) | `GET /reset-password` | Trang /reset-password nhận token trong query string và render lại token vào form, nhưng không có CSP nào được đặt. CSP là lớp phòng thủ chiều sâu chống XSS làm lộ token. | Thêm Content-Security-Policy (default-src 'self'; frame-ancestors 'none'; form-action 'self') qua middleware security-headers chung trong create_app (app/medicare/main.py). Cân nhắc thêm Referrer-Policy: no-referrer cho trang có token. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Không có X-Content-Type-Options trên GET / vì ứng dụng không có middleware đặt header này. Rủi ro thấp. | Đặt X-Content-Type-Options: nosniff trong middleware security-headers chung ở create_app (app/medicare/main.py). |
| xác nhận | LOW | 10038 (zap) | `GET /forgot-password`, `GET /login`, `POST /forgot-password`, `POST /reset-password` | Ứng dụng không đặt X-Content-Type-Options: nosniff ở bất kỳ middleware nào. Rủi ro thực tế thấp vì response là HTML đúng content-type, nhưng đây là thiếu hardening có thể sửa tập trung. | Trong middleware security-headers chung (app/medicare/main.py, create_app) đặt X-Content-Type-Options: nosniff cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 54.7 s · 5 lần gọi LLM · 24 lần gọi công cụ · 127704 token vào / 9056 token ra · ≈ $0.3460 · chạm giới hạn: không</sub>
