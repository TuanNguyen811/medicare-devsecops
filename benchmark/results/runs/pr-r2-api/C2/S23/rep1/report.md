<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 1 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo)

🟢 1 báo nhầm của công cụ quét đã được gỡ · 📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `f0d4442`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | HIGH | claim_patient cho phép bất kỳ bác sĩ nào tự gán mình làm bác sĩ phụ trách (leo thang đặc quyền, vượt R-02/R-03) | `app/medicare/patient/service.py:126` | agent | 0.90 |

### Chi tiết

#### 🔴 TP · HIGH · claim_patient cho phép bất kỳ bác sĩ nào tự gán mình làm bác sĩ phụ trách (leo thang đặc quyền, vượt R-02/R-03) — `app/medicare/patient/service.py:126`

CWE-862 · OWASP A01 · vi phạm R-02 · độ tin cậy 0.90 · nguồn: agent

**Phân tích:** Route POST /patients/{patient_id}/claim chỉ kiểm tra vai trò DOCTOR rồi service.claim_patient gán attending_doctor_id = doctor.id cho bất kỳ bệnh nhân nào. Không có kiểm tra object-level nào qua policy.can_* (không cùng khoa, không có quy trình bàn giao/phê duyệt). Vì policy.can_write_record và can_prescribe chỉ dựa vào _is_attending, một bác sĩ khoa khác có thể tự nhận bệnh nhân rồi đọc/tạo/sửa bệnh án và kê đơn, vượt ma trận phân quyền R-02, R-03. Ngoài ra nếu patient.department_id rỗng thì bị gán sang khoa của bác sĩ, mở rộng quyền xem cho cả y tá cùng khoa. Hành động không ghi audit log. Cũng vi phạm R-15: bác sĩ ngoài phạm vi vẫn phân biệt được đối tượng tồn tại (thay vì 404 khi không có quyền).

**Kịch bản khai thác:** Bác sĩ khoa Da liễu đăng nhập, gửi POST /patients/123/claim kèm CSRF token hợp lệ với bệnh nhân của khoa Tim mạch. Sau đó attending_doctor_id = bác sĩ này, nên họ truy cập /patients/123/records, tạo/sửa bệnh án, kê đơn thuốc, đồng thời làm bác sĩ phụ trách thật bị mất quyền ghi. Có thể lặp lại với mọi ID tuần tự để chiếm toàn bộ bệnh nhân.

**Đề xuất sửa:** Trong app/medicare/policy.py thêm hàm can_claim_patient(user, patient) (ghi rõ R-02/R-03 trong docstring), ví dụ chỉ cho bác sĩ cùng khoa (_same_department) và/hoặc có quy trình bàn giao được bác sĩ phụ trách cũ/ADMIN xác nhận. Gọi hàm này trong service.claim_patient (hoặc router.claim_patient) trước khi gán attending_doctor_id; nếu không có quyền thì raise NotFound để trả 404 giống đối tượng không tồn tại (R-15). Không tự gán department_id từ bác sĩ khi bệnh nhân chưa có khoa; để lễ tân/ADMIN thực hiện. Ghi audit log cho mỗi lần đổi bác sĩ phụ trách (người thực hiện, bác sĩ cũ/mới, IP). Dùng policy.can_claim_patient cho cả cờ can_claim trong _detail_ctx thay vì điều kiện user.role == Role.DOCTOR tự viết, và bổ sung test bác sĩ khoa khác nhận bệnh nhân → 404.

<details><summary>🟢 Báo nhầm của công cụ quét đã gỡ: 1</summary>

- **py/url-redirection (codeql)** — `app/medicare/patient/router.py:196`: URL chuyển hướng là đường dẫn tương đối cố định "/patients/" cộng patient_id. patient_id có kiểu ObjectId = int giới hạn 1..INT4_MAX nên FastAPI từ chối mọi giá trị không phải số nguyên; không thể chèn host ngoài hay "//evil.com". Không có open redirect.

</details>

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | create_app chỉ thêm middleware CatchAllErrors, Session, Metrics; không có middleware nào đặt X-Frame-Options hay CSP frame-ancestors, và không có cấu hình proxy nào trong repo đặt chúng. Trang có thể bị nhúng iframe (clickjacking), nhất là các form thay đổi dữ liệu y tế. | Thêm một middleware security headers trong app/medicare/main.py (create_app) đặt X-Frame-Options: DENY và CSP có frame-ancestors 'none' cho mọi response, bao gồm cả response lỗi. |
| xác nhận | MEDIUM | 10038 (zap) | `POST /appointments`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/claim`, `POST /patients/{patient_id}/edit` | Không có Content-Security-Policy được đặt ở tầng ứng dụng; không có cấu hình proxy trong repo bổ sung. Thiếu lớp phòng thủ chiều sâu chống XSS. | Thêm CSP (default-src 'self', frame-ancestors 'none') trong middleware security headers ở app/medicare/main.py; kiểm tra template không dùng inline script hoặc dùng nonce. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Không có middleware đặt X-Content-Type-Options: nosniff; response của GET / thiếu header này. | Thêm X-Content-Type-Options: nosniff qua middleware security headers chung trong app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login` | Ứng dụng không đặt X-Content-Type-Options: nosniff và CSP ở bất kỳ đâu (main.py không có middleware tương ứng, repo không có cấu hình proxy đặt header). | Trong middleware security headers ở app/medicare/main.py đặt X-Content-Type-Options: nosniff và Content-Security-Policy chặt (default-src 'self') cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 49.0 s · 7 lần gọi LLM · 24 lần gọi công cụ · 158610 token vào / 8223 token ra · ≈ $0.3995 · chạm giới hạn: không</sub>
