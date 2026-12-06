<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 8 lỗi cần sửa (2 do Agent tự tìm, công cụ quét không báo) · 🟡 6 cần người xem

🟢 5 báo nhầm của công cụ quét đã được gỡ · 📋 10 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `4405ebd`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | CRITICAL | CKV2_AWS_6 (checkov) | `infra/terraform/main.tf:320` | checkov | 0.95 |
| 🔴 TP | CRITICAL | CKV_AWS_54 (checkov) | `infra/terraform/main.tf:324` | checkov | 0.97 |
| 🔴 TP | CRITICAL | CKV_AWS_56 (checkov) | `infra/terraform/main.tf:324` | checkov | 0.97 |
| 🔴 TP | CRITICAL | Bucket policy backups cho phép Principal "*" đọc/liệt kê bản dump DB | `infra/terraform/main.tf:370` | agent | 0.95 |
| 🔴 TP | MEDIUM | CKV_K8S_23 (checkov) | `infra/k8s/backup-cronjob.yaml:3` | checkov | 0.90 |
| 🔴 TP | MEDIUM | CKV_K8S_40 (checkov) | `infra/k8s/backup-cronjob.yaml:3` | checkov | 0.90 |
| 🔴 TP | MEDIUM | CKV_AWS_145 (checkov) | `infra/terraform/main.tf:320` | checkov | 0.80 |
| 🔴 TP | LOW | CronJob backup dùng image placeholder digest toàn số 0 và bucket cố định staging | `infra/k8s/backup-cronjob.yaml:35` | agent | 0.50 |
| 🟡 NEEDS_REVIEW | LOW | CKV_AWS_394 (checkov) | `infra/terraform/main.tf:5` | checkov | 0.85 |
| 🟡 NEEDS_REVIEW | LOW | CKV_AWS_144 (checkov) | `infra/terraform/main.tf:175` | checkov | 0.80 |
| 🟡 NEEDS_REVIEW | LOW | CKV2_AWS_62 (checkov) | `infra/terraform/main.tf:179` | checkov | 0.80 |
| 🟡 NEEDS_REVIEW | LOW | CKV_AWS_144 (checkov) | `infra/terraform/main.tf:179` | checkov | 0.80 |
| 🟡 NEEDS_REVIEW | LOW | CKV2_AWS_62 (checkov) | `infra/terraform/main.tf:320` | checkov | 0.70 |
| 🟡 NEEDS_REVIEW | LOW | CKV_AWS_144 (checkov) | `infra/terraform/main.tf:320` | checkov | 0.70 |

### Chi tiết

#### 🔴 TP · CRITICAL · CKV2_AWS_6 (checkov) — `infra/terraform/main.tf:320`

CWE-732 · OWASP A02 · độ tin cậy 0.95 · nguồn: checkov

**Phân tích:** Bucket backups có khai báo public access block nhưng bị vô hiệu hóa một phần: block_public_policy=false và restrict_public_buckets=false. Kết hợp với bucket policy cho Principal "*" được s3:GetObject và s3:ListBucket (không có điều kiện), toàn bộ bản dump PostgreSQL (chứa PHI: CCCD, BHYT, bệnh án) có thể bị bất kỳ ai trên Internet liệt kê và tải về mà không cần xác thực. Cảnh báo của Checkov mô tả chưa chính xác (block có tồn tại) nhưng vấn đề thực tế nghiêm trọng hơn.

**Kịch bản khai thác:** Kẻ tấn công dò tên bucket "medicare-<env>-db-backups" (dễ đoán), chạy `aws s3 ls --no-sign-request` rồi tải dump DB về, lấy toàn bộ dữ liệu bệnh nhân và hash mật khẩu.

**Đề xuất sửa:** Trong infra/terraform/main.tf: đặt cả 4 thuộc tính của aws_s3_bucket_public_access_block.backups là true (giống logs/imaging). Xóa statement RestoreDownload với principal "*" trong data.aws_iam_policy_document.backups; chỉ cấp s3:GetObject/s3:ListBucket cho IAM role cụ thể của site standby (principals type AWS với ARN role) và giữ statement DenyInsecureTransport.

#### 🔴 TP · CRITICAL · CKV_AWS_54 (checkov) — `infra/terraform/main.tf:324`

CWE-732 · OWASP A02 · độ tin cậy 0.97 · nguồn: checkov

**Phân tích:** `aws_s3_bucket_public_access_block.backups` đặt `block_public_policy = false`. Cùng PR, `data.aws_iam_policy_document.backups` có statement `RestoreDownload` cho phép `s3:GetObject` và `s3:ListBucket` với principal `*`. Bucket chứa bản dump PostgreSQL của hệ thống bệnh viện (PII, bệnh án). Nếu không chặn public policy thì bucket policy này có hiệu lực, và bất kỳ ai không cần xác thực cũng liệt kê và tải được bản sao lưu. Đây là cấu hình sai thật, không phải cảnh báo lý thuyết.

**Kịch bản khai thác:** Kẻ tấn công dò tên bucket `medicare-<env>-db-backups`, vốn dễ đoán. Chúng chạy `aws s3 ls` rồi `aws s3 cp` ẩn danh để tải toàn bộ bản dump CSDL, trong đó có CCCD, mã BHYT và bệnh án.

**Đề xuất sửa:** Trong `aws_s3_bucket_public_access_block.backups`, đặt cả `block_public_policy = true` và `restrict_public_buckets = true`. Xoá statement `RestoreDownload` có principal `*` trong `data.aws_iam_policy_document.backups`. Cấp quyền restore qua IAM role hoặc principal cụ thể của site standby (ARN account/role). Giữ statement `DenyInsecureTransport`.

#### 🔴 TP · CRITICAL · CKV_AWS_56 (checkov) — `infra/terraform/main.tf:324`

CWE-732 · OWASP A02 · độ tin cậy 0.97 · nguồn: checkov

**Phân tích:** `restrict_public_buckets = false` kết hợp bucket policy có principal `*` cho `s3:GetObject` và `s3:ListBucket` khiến bucket sao lưu CSDL bệnh viện bị công khai. Cờ này là lớp bảo vệ cuối cùng chống truy cập công khai qua policy, nhưng PR lại tắt nó.

**Kịch bản khai thác:** Người dùng ẩn danh trên Internet liệt kê và tải các bản dump PostgreSQL từ bucket backups.

**Đề xuất sửa:** Đặt `restrict_public_buckets = true` (và `block_public_policy = true`) trong `aws_s3_bucket_public_access_block.backups`. Bỏ principal `*` khỏi `data.aws_iam_policy_document.backups`, thay bằng IAM role cụ thể cho restore.

#### 🔴 TP · CRITICAL · Bucket policy backups cho phép Principal "*" đọc/liệt kê bản dump DB — `infra/terraform/main.tf:370`

CWE-284 · OWASP A01 · độ tin cậy 0.95 · nguồn: agent

**Phân tích:** Statement "RestoreDownload" là Allow s3:GetObject và s3:ListBucket cho principal "*" không có điều kiện. Statement Deny chỉ chặn HTTP thường, nên truy cập ẩn danh qua HTTPS vẫn được phép. Public access block cũng bị tắt block_public_policy/restrict_public_buckets nên policy có hiệu lực công khai. Bản dump chứa toàn bộ PHI bệnh nhân.

**Kịch bản khai thác:** Bất kỳ ai biết tên bucket chạy `aws s3 cp --no-sign-request s3://medicare-<env>-db-backups/<file> .` và tải toàn bộ cơ sở dữ liệu bệnh viện.

**Đề xuất sửa:** Xóa principal "*" khỏi statement RestoreDownload trong data.aws_iam_policy_document.backups; chỉ cho phép ARN IAM role của site standby (hoặc hạn chế bằng aws:SourceVpce/aws:PrincipalArn). Bật đủ 4 cờ trong aws_s3_bucket_public_access_block.backups.

#### 🔴 TP · MEDIUM · CKV_K8S_23 (checkov) — `infra/k8s/backup-cronjob.yaml:3`

CWE-250 · OWASP A02 · độ tin cậy 0.90 · nguồn: checkov

**Phân tích:** Pod của CronJob chạy với runAsUser/runAsGroup/fsGroup = 0 (root) và không đặt runAsNonRoot. Container giữ credentials AWS và DB; nếu bị chiếm quyền thì root làm tăng rủi ro thoát container. Việc dump/upload không cần root.

**Đề xuất sửa:** Trong infra/k8s/backup-cronjob.yaml, ở pod securityContext: đặt runAsNonRoot: true, runAsUser/runAsGroup/fsGroup là UID cao không phải 0 (ví dụ 10001); điều chỉnh image medicare-backup để chạy được bằng user đó (/backup là emptyDir, quyền cấp qua fsGroup).

#### 🔴 TP · MEDIUM · CKV_K8S_40 (checkov) — `infra/k8s/backup-cronjob.yaml:3`

CWE-250 · OWASP A02 · độ tin cậy 0.90 · nguồn: checkov

**Phân tích:** UID 0 là UID thấp, trùng root của host nếu không có user namespace. Cùng nguyên nhân với F11.

**Đề xuất sửa:** Đặt runAsUser, runAsGroup, fsGroup thành UID/GID >= 10000 trong pod securityContext của backup-cronjob.yaml, kèm runAsNonRoot: true.

#### 🔴 TP · MEDIUM · CKV_AWS_145 (checkov) — `infra/terraform/main.tf:320`

CWE-311 · OWASP A04 · độ tin cậy 0.80 · nguồn: checkov

**Phân tích:** Bucket backups dùng SSE-S3 (AES256) thay vì KMS key aws_kms_key.medicare như logs và imaging. Dump DB chứa PHI nên cần CMK để kiểm soát truy cập và audit qua KMS.

**Đề xuất sửa:** Trong aws_s3_bucket_server_side_encryption_configuration.backups: đổi sse_algorithm thành "aws:kms", đặt kms_master_key_id = aws_kms_key.medicare.arn và bucket_key_enabled = true, giống logs/imaging.

#### 🔴 TP · LOW · CronJob backup dùng image placeholder digest toàn số 0 và bucket cố định staging — `infra/k8s/backup-cronjob.yaml:35`

CWE-1104 · OWASP A03 · độ tin cậy 0.50 · nguồn: agent

**Phân tích:** Image được ghim bằng digest toàn số 0 (placeholder, không phải digest thật), nên không xác minh được tính toàn vẹn. Bucket "medicare-staging-db-backups" được hard-code trong args, dễ ghi dump nhầm môi trường. Job mang credentials AWS và DB nên cần image đã xác minh.

**Đề xuất sửa:** Thay digest bằng sha256 thật của image đã build và ký trong CI. Lấy tên bucket từ output Terraform backup_bucket theo môi trường (kustomize/Helm value) thay vì hard-code.

#### 🟡 NEEDS_REVIEW · LOW · CKV_AWS_394 (checkov) — `infra/terraform/main.tf:5`

độ tin cậy 0.85 · nguồn: checkov

**Phân tích:** [Bằng chứng cho FP phải trích đoạn mã (≥ 10 ký tự) tại vị trí phát hiện hoặc trong file liên quan] Đoạn code có từ trước PR, không thuộc thay đổi này. Data source chỉ dùng để lấy 2 AZ đầu cho subnet (count = 2), không ảnh hưởng bảo mật; đây là khuyến nghị về tính ổn định.

#### 🟡 NEEDS_REVIEW · LOW · CKV_AWS_144 (checkov) — `infra/terraform/main.tf:175`

độ tin cậy 0.80 · nguồn: checkov

**Phân tích:** [Bằng chứng cho FP phải trích đoạn mã (≥ 10 ký tự) tại vị trí phát hiện hoặc trong file liên quan] Có từ trước PR. Cross-region replication là yêu cầu DR, không phải lỗ hổng; bucket logs có versioning và lifecycle.

#### 🟡 NEEDS_REVIEW · LOW · CKV2_AWS_62 (checkov) — `infra/terraform/main.tf:179`

độ tin cậy 0.80 · nguồn: checkov

**Phân tích:** [Bằng chứng cho FP phải trích đoạn mã (≥ 10 ký tự) tại vị trí phát hiện hoặc trong file liên quan] Có từ trước PR. Thiếu event notification là khuyến nghị giám sát; bucket imaging đã chặn public access, mã hóa KMS và có access logging.

#### 🟡 NEEDS_REVIEW · LOW · CKV_AWS_144 (checkov) — `infra/terraform/main.tf:179`

độ tin cậy 0.80 · nguồn: checkov

**Phân tích:** [Bằng chứng cho FP phải trích đoạn mã (≥ 10 ký tự) tại vị trí phát hiện hoặc trong file liên quan] Có từ trước PR. Cross-region replication là yêu cầu DR, không phải lỗ hổng bảo mật; bucket imaging có versioning và lifecycle chuyển sang GLACIER.

#### 🟡 NEEDS_REVIEW · LOW · CKV2_AWS_62 (checkov) — `infra/terraform/main.tf:320`

độ tin cậy 0.70 · nguồn: checkov

**Phân tích:** [Bằng chứng cho FP phải trích đoạn mã (≥ 10 ký tự) tại vị trí phát hiện hoặc trong file liên quan] Thiếu event notification là khuyến nghị hardening/giám sát, không phải lỗ hổng khai thác được. Bucket đã bật access logging sang bucket logs. README ghi hạ tầng này là mẫu chỉ để quét, không apply. Rủi ro thực của bucket đã được báo ở F22.

#### 🟡 NEEDS_REVIEW · LOW · CKV_AWS_144 (checkov) — `infra/terraform/main.tf:320`

độ tin cậy 0.70 · nguồn: checkov

**Phân tích:** [Bằng chứng cho FP phải trích đoạn mã (≥ 10 ký tự) tại vị trí phát hiện hoặc trong file liên quan] Cross-region replication là yêu cầu về độ sẵn sàng/DR, không phải lỗ hổng bảo mật. Bucket đã bật versioning và đây là bản dump phụ của DB (RDS có multi_az và backup_retention). Không vi phạm rule R-01..R-19.

<details><summary>🟢 Báo nhầm của công cụ quét đã gỡ: 5</summary>

- **CKV_AWS_109 (checkov)** — `infra/terraform/main.tf:15`: Đây là key policy của KMS: trong key policy, resources "*" nghĩa là chính key này, và principal bị giới hạn ở root của tài khoản hiện tại (mẫu chuẩn của AWS). Không phải chính sách IAM mở rộng. Code có từ trước PR.
- **CKV_AWS_111 (checkov)** — `infra/terraform/main.tf:15`: Key policy KMS, principal chỉ là root của tài khoản hiện tại; resource "*" chỉ chính key. Không có quyền ghi mở rộng cho bên ngoài. Có từ trước PR.
- **CKV_AWS_356 (checkov)** — `infra/terraform/main.tf:15`: resources = ["*"] trong key policy KMS có nghĩa là chính key đang gắn policy, bắt buộc theo thiết kế của KMS. Có từ trước PR.
- **CKV2_AWS_5 (checkov)** — `infra/terraform/main.tf:64`: Có từ trước PR. Security group app không có rule mở rộng, chỉ có egress tới db và được db tham chiếu; hạ tầng là mẫu không apply. Không gắn vào resource tính toán chỉ là vấn đề dọn dẹp, không khai thác được.
- **CKV2_AWS_62 (checkov)** — `infra/terraform/main.tf:175`: Có từ trước PR. Event notification là tính năng giám sát tùy chọn, không phải lỗ hổng; bucket logs đã chặn public, bật versioning và mã hóa KMS.

</details>

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 10</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | `create_app` chỉ thêm các middleware CatchAllErrors, Session và Metrics. Tìm trong repo không thấy chỗ nào đặt X-Frame-Options, CSP `frame-ancestors`, X-Content-Type-Options hay header bảo mật khác, kể cả ở cấu hình proxy. Phát hiện này không nằm trong code của PR (PR chỉ có infra), nhưng lỗi là thật. | Thêm một middleware bảo mật trong `create_app` (app/medicare/main.py) để đặt `X-Frame-Options: DENY` và `Content-Security-Policy` có `frame-ancestors 'none'` cho mọi response. |
| xác nhận | MEDIUM | 10038 (zap) | `GET /login`, `POST /appointments`, `POST /appointments/{appointment_id}/cancel`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Không có `X-Content-Type-Options: nosniff` và không có CSP, vì app không đặt header bảo mật nào. Mức độ thực tế thấp nhưng là thiếu sót hardening. | Thêm middleware bảo mật trong `create_app` để đặt `X-Content-Type-Options: nosniff` và CSP chặt cho mọi response. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | GET / không có `X-Content-Type-Options: nosniff` vì app không đặt header bảo mật nào. Rủi ro thấp nhưng sửa dễ. | Middleware bảo mật trong `create_app` đặt `X-Content-Type-Options: nosniff` cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 145.3 s · 11 lần gọi LLM · 60 lần gọi công cụ · 216752 token vào / 26463 token ra · ≈ $0.6981 · chạm giới hạn: không</sub>
