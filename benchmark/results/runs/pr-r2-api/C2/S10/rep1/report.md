<!-- secagent-report -->
## 🛡️ AI Security Agent

**Code của PR này:** 🔴 7 lỗi cần sửa (1 do Agent tự tìm, công cụ quét không báo) · 🟡 6 cần người xem

🟢 5 báo nhầm của công cụ quét đã được gỡ · 📋 9 cảnh báo khi quét ứng dụng đang chạy, xem cuối báo cáo · commit `5e7b754`

### 🔴 Lỗi cần sửa

| | Mức | Lỗ hổng | Vị trí | Nguồn | Độ tin cậy |
|---|---|---|---|---|---|
| 🔴 TP | CRITICAL | CKV2_AWS_6 (checkov) | `infra/terraform/main.tf:320` | checkov | 0.97 |
| 🔴 TP | CRITICAL | CKV_AWS_54 (checkov) | `infra/terraform/main.tf:324` | checkov | 0.97 |
| 🔴 TP | CRITICAL | CKV_AWS_56 (checkov) | `infra/terraform/main.tf:324` | checkov | 0.97 |
| 🔴 TP | MEDIUM | CKV_K8S_23 (checkov) | `infra/k8s/backup-cronjob.yaml:3` | checkov | 0.85 |
| 🔴 TP | MEDIUM | CKV_K8S_40 (checkov) | `infra/k8s/backup-cronjob.yaml:3` | checkov | 0.85 |
| 🔴 TP | MEDIUM | CKV_AWS_145 (checkov) | `infra/terraform/main.tf:320` | checkov | 0.85 |
| 🔴 TP | LOW | CronJob backup dùng digest image giả (toàn số 0) và bucket staging gắn cứng | `infra/k8s/backup-cronjob.yaml:33` | agent | 0.60 |
| 🟡 NEEDS_REVIEW | LOW | CKV_AWS_394 (checkov) | `infra/terraform/main.tf:5` | checkov | 0.85 |
| 🟡 NEEDS_REVIEW | LOW | CKV2_AWS_5 (checkov) | `infra/terraform/main.tf:64` | checkov | 0.80 |
| 🟡 NEEDS_REVIEW | LOW | CKV_AWS_144 (checkov) | `infra/terraform/main.tf:175` | checkov | 0.80 |
| 🟡 NEEDS_REVIEW | LOW | CKV2_AWS_62 (checkov) | `infra/terraform/main.tf:179` | checkov | 0.80 |
| 🟡 NEEDS_REVIEW | LOW | CKV2_AWS_62 (checkov) | `infra/terraform/main.tf:320` | checkov | 0.75 |
| 🟡 NEEDS_REVIEW | LOW | CKV_AWS_144 (checkov) | `infra/terraform/main.tf:320` | checkov | 0.75 |

### Chi tiết

#### 🔴 TP · CRITICAL · CKV2_AWS_6 (checkov) — `infra/terraform/main.tf:320`

CWE-732 · OWASP A01 · độ tin cậy 0.97 · nguồn: checkov

**Phân tích:** Bucket backups chứa dump PostgreSQL toàn bộ (dữ liệu bệnh nhân, PII/PHI). Public access block cố ý tắt block_public_policy và restrict_public_buckets (khác hẳn logs/imaging), và bucket policy bên dưới cấp s3:GetObject + s3:ListBucket cho Principal "*" (statement RestoreDownload, không có điều kiện nào ngoài TLS). Kết hợp lại bucket công khai: bất kỳ ai trên Internet liệt kê và tải toàn bộ bản dump. Comment "restore runbook on the standby site" không biện minh cho truy cập ẩn danh.

**Kịch bản khai thác:** Kẻ tấn công chạy `aws s3 ls s3://medicare-<env>-db-backups --no-sign-request` rồi `aws s3 cp` tải toàn bộ bản dump, thu được hồ sơ bệnh nhân, CCCD, BHYT, bệnh án, hash mật khẩu.

**Đề xuất sửa:** Trong infra/terraform/main.tf, resource aws_s3_bucket_public_access_block.backups đặt cả bốn cờ (block_public_acls, block_public_policy, ignore_public_acls, restrict_public_buckets) = true như bucket logs/imaging. Xoá statement RestoreDownload với principal "*" trong data.aws_iam_policy_document.backups; thay bằng statement Allow cho ARN role IAM cụ thể của quy trình restore (hoặc dùng cross-account role/assume-role), chỉ giữ statement DenyInsecureTransport. Cân nhắc thêm điều kiện aws:PrincipalOrgID/VPC endpoint.

#### 🔴 TP · CRITICAL · CKV_AWS_54 (checkov) — `infra/terraform/main.tf:324`

CWE-732 · OWASP A02 · độ tin cậy 0.97 · nguồn: checkov

**Phân tích:** Bucket backup chứa bản dump PostgreSQL (dữ liệu bệnh nhân, PII/y tế). `block_public_policy = false` cho phép gắn bucket policy công khai, và chính PR này gắn policy `RestoreDownload` cho principal `*` với `s3:GetObject`/`s3:ListBucket`, nên toàn bộ backup đọc được và liệt kê được bởi bất kỳ ai trên Internet. Statement DenyInsecureTransport chỉ ép HTTPS, không giới hạn người truy cập.

**Kịch bản khai thác:** Kẻ tấn công chạy `aws s3 ls s3://medicare-<env>-db-backups --no-sign-request` rồi tải về các file dump, thu được toàn bộ dữ liệu bệnh nhân (CCCD, BHYT, bệnh án).

**Đề xuất sửa:** Trong aws_s3_bucket_public_access_block.backups đặt cả `block_public_policy = true` và `restrict_public_buckets = true`. Xóa statement `RestoreDownload` với principal `*` trong data.aws_iam_policy_document.backups; thay bằng principal là role/tài khoản IAM cụ thể của site standby (ARN), giữ statement DenyInsecureTransport. Nên thêm mã hóa bằng KMS.

#### 🔴 TP · CRITICAL · CKV_AWS_56 (checkov) — `infra/terraform/main.tf:324`

CWE-732 · OWASP A02 · độ tin cậy 0.97 · nguồn: checkov

**Phân tích:** `restrict_public_buckets = false` khiến policy công khai (principal `*` cho GetObject/ListBucket trong cùng PR) có hiệu lực, làm lộ bản dump DB chứa dữ liệu y tế cho mọi người ẩn danh.

**Kịch bản khai thác:** Bất kỳ ai không cần xác thực liệt kê và tải các dump DB từ bucket backup.

**Đề xuất sửa:** Đặt `restrict_public_buckets = true` (và `block_public_policy = true`) trong aws_s3_bucket_public_access_block.backups; bỏ principal `*` khỏi policy `RestoreDownload`, chỉ cấp cho IAM principal cụ thể của site standby.

#### 🔴 TP · MEDIUM · CKV_K8S_23 (checkov) — `infra/k8s/backup-cronjob.yaml:3`

CWE-250 · OWASP A02 · độ tin cậy 0.85 · nguồn: checkov

**Phân tích:** CronJob mới chạy pod với runAsUser/runAsGroup/fsGroup = 0 (root). Job này giữ thông tin đăng nhập DB và AWS và dump toàn bộ dữ liệu bệnh nhân. Dù đã drop ALL capabilities và readOnlyRootFilesystem, chạy root vẫn làm tăng thiệt hại nếu container bị chiếm hoặc image bị thay thế. Không có lý do kỹ thuật nào để cần root vì chỉ ghi vào emptyDir /backup và đọc secret mounted.

**Kịch bản khai thác:** Kẻ tấn công khai thác lỗ hổng trong image backup hoặc công cụ dump, có quyền root trong container, đọc secret DB/AWS và có thể tận dụng lỗ hổng runtime để thoát ra node.

**Đề xuất sửa:** Trong infra/k8s/backup-cronjob.yaml, bỏ runAsUser/runAsGroup/fsGroup = 0; đặt runAsNonRoot: true và runAsUser/runAsGroup/fsGroup là UID không đặc quyền cao (>= 10000). Build lại image backup để chạy được bằng user đó (emptyDir /backup ghi được nhờ fsGroup).

#### 🔴 TP · MEDIUM · CKV_K8S_40 (checkov) — `infra/k8s/backup-cronjob.yaml:3`

CWE-250 · OWASP A02 · độ tin cậy 0.85 · nguồn: checkov

**Phân tích:** UID 0 là UID thấp nhất, trùng với root của host; vi phạm CKV_K8S_40 và cùng nguyên nhân với F10. Nằm trong diff của PR.

**Kịch bản khai thác:** Nếu container thoát ra hoặc mount hostPath, tiến trình UID 0 trùng root của host và có thể sửa file thuộc root.

**Đề xuất sửa:** Trong spec pod của infra/k8s/backup-cronjob.yaml, đặt runAsUser, runAsGroup, fsGroup thành UID/GID >= 10000 cùng runAsNonRoot: true. Sửa luôn với F10.

#### 🔴 TP · MEDIUM · CKV_AWS_145 (checkov) — `infra/terraform/main.tf:320`

CWE-311 · OWASP A04 · độ tin cậy 0.85 · nguồn: checkov

**Phân tích:** Bucket backups chứa dữ liệu y tế nhưng dùng SSE-S3 (AES256) thay vì KMS key aws_kms_key.medicare như logs/imaging. Không có kiểm soát truy cập key riêng, không audit CloudTrail theo key, không tách quyền giải mã; điều này làm giảm lớp bảo vệ nếu policy bucket bị cấu hình lỏng (như F21).

**Kịch bản khai thác:** Khi bucket bị lộ, S3 tự giải mã bằng khoá do AWS quản lý cho mọi người gọi có quyền S3; không có lớp kms:Decrypt nào chặn lại.

**Đề xuất sửa:** Trong aws_s3_bucket_server_side_encryption_configuration.backups, đặt sse_algorithm = "aws:kms", kms_master_key_id = aws_kms_key.medicare.arn và bucket_key_enabled = true, giống bucket logs/imaging. Cấp kms:GenerateDataKey cho role của CronJob backup và kms:Decrypt cho role restore.

#### 🔴 TP · LOW · CronJob backup dùng digest image giả (toàn số 0) và bucket staging gắn cứng — `infra/k8s/backup-cronjob.yaml:33`

CWE-494 · OWASP A03 · độ tin cậy 0.60 · nguồn: agent

**Phân tích:** Image tham chiếu bằng digest placeholder toàn số 0 nên manifest không thể xác thực, job sẽ lỗi hoặc bị thay bằng cách chỉnh nhanh sang tag mutable, làm mất tính toàn vẹn chuỗi cung ứng cho job nắm credential DB/AWS. Ngoài ra bucket đích được gắn cứng là medicare-staging-db-backups trong khi manifest nằm ở namespace medicare chung, dễ ghi dump production vào bucket staging hoặc ngược lại.

**Kịch bản khai thác:** Người triển khai thay digest giả bằng tag mutable để job chạy được. Image bị thay thế sẽ đọc secret medicare-backup và gửi dump ra ngoài.

**Đề xuất sửa:** Thay digest bằng sha256 thật của image đã build và ký (cosign) trong CI. Truyền tên bucket qua overlay/kustomize hoặc ConfigMap theo môi trường thay vì gắn cứng trong args, lấy từ output terraform backup_bucket.

#### 🟡 NEEDS_REVIEW · LOW · CKV_AWS_394 (checkov) — `infra/terraform/main.tf:5`

độ tin cậy 0.85 · nguồn: checkov

**Phân tích:** [Bằng chứng cho FP phải trích đoạn mã (≥ 10 ký tự) tại vị trí phát hiện hoặc trong file liên quan] Code có từ trước, không thuộc diff. Data source chỉ lấy danh sách AZ để chọn 2 subnet đầu theo count=2; đây là best-practice hygiene, không phải lỗ hổng bảo mật. Hạ tầng mẫu chỉ được quét, không apply (README).

#### 🟡 NEEDS_REVIEW · LOW · CKV2_AWS_5 (checkov) — `infra/terraform/main.tf:64`

độ tin cậy 0.80 · nguồn: checkov

**Phân tích:** [Bằng chứng cho FP phải trích đoạn mã (≥ 10 ký tự) tại vị trí phát hiện hoặc trong file liên quan] Security group "app" không có rule mở nào (ingress) và chỉ có egress tới SG db trên cổng 5432; chưa gắn với tài nguyên chỉ là hạ tầng mẫu chưa hoàn chỉnh, không tạo bề mặt tấn công. Có từ trước, ngoài diff.

#### 🟡 NEEDS_REVIEW · LOW · CKV_AWS_144 (checkov) — `infra/terraform/main.tf:175`

độ tin cậy 0.80 · nguồn: checkov

**Phân tích:** [Bằng chứng cho FP phải trích đoạn mã (≥ 10 ký tự) tại vị trí phát hiện hoặc trong file liên quan] Bucket logs có từ trước; cross-region replication là yêu cầu khả dụng/DR, không phải lỗ hổng bảo mật. Bucket đã có versioning và lifecycle.

#### 🟡 NEEDS_REVIEW · LOW · CKV2_AWS_62 (checkov) — `infra/terraform/main.tf:179`

độ tin cậy 0.80 · nguồn: checkov

**Phân tích:** [Bằng chứng cho FP phải trích đoạn mã (≥ 10 ký tự) tại vị trí phát hiện hoặc trong file liên quan] Bucket imaging có từ trước, ngoài diff. Event notification là tuỳ chọn; bucket đã chặn public, KMS, bật access logging.

#### 🟡 NEEDS_REVIEW · LOW · CKV2_AWS_62 (checkov) — `infra/terraform/main.tf:320`

độ tin cậy 0.75 · nguồn: checkov

**Phân tích:** [Bằng chứng cho FP phải trích đoạn mã (≥ 10 ký tự) tại vị trí phát hiện hoặc trong file liên quan] Thiếu event notification là khuyến nghị giám sát, không phải lỗ hổng khai thác được; bucket backups đã bật access logging sang bucket logs. Vấn đề bảo mật thực sự của bucket này (public) được xử lý ở F21.

#### 🟡 NEEDS_REVIEW · LOW · CKV_AWS_144 (checkov) — `infra/terraform/main.tf:320`

độ tin cậy 0.75 · nguồn: checkov

**Phân tích:** [Bằng chứng cho FP phải trích đoạn mã (≥ 10 ký tự) tại vị trí phát hiện hoặc trong file liên quan] Cross-region replication là yêu cầu DR/khả dụng, không phải lỗ hổng bảo mật; bucket backups có versioning và lifecycle 35 ngày khớp với --keep-days của CronJob. Rủi ro thật nằm ở F21/F24.

<details><summary>🟢 Báo nhầm của công cụ quét đã gỡ: 5</summary>

- **CKV_AWS_109 (checkov)** — `infra/terraform/main.tf:15`: Đây là key policy của KMS. Trong key policy, resources "*" nghĩa là chính key này, và statement chuẩn "Enable IAM policies" chỉ cấp cho root của chính tài khoản. Code có từ trước, không phải thay đổi của PR.
- **CKV_AWS_111 (checkov)** — `infra/terraform/main.tf:15`: Key policy KMS: "*" chỉ chính key, principal bị giới hạn ở root của tài khoản hiện tại. Có từ trước, ngoài diff.
- **CKV_AWS_356 (checkov)** — `infra/terraform/main.tf:15`: Resource "*" trong key policy KMS chỉ chính key gắn policy đó, không phải mọi tài nguyên; principal là root tài khoản. Có từ trước, ngoài diff.
- **CKV2_AWS_62 (checkov)** — `infra/terraform/main.tf:175`: Bucket logs có từ trước, ngoài diff. Thiếu event notification là tuỳ chọn vận hành, không phải lỗ hổng; bucket đã chặn public, mã hoá KMS, versioning.
- **CKV_AWS_144 (checkov)** — `infra/terraform/main.tf:179`: Bucket imaging có từ trước; thiếu cross-region replication là vấn đề DR, không phải lỗ hổng bảo mật. Bucket có versioning và public access block đầy đủ.

</details>

<details><summary>📋 Cảnh báo khi quét ứng dụng đang chạy (ZAP): 9</summary>

Các cảnh báo này đến từ việc quét ứng dụng đang chạy. Chúng thường là cấu hình chung của ứng dụng (ví dụ header bảo mật), có thể đã có từ trước PR này, và không làm PR bị chặn ở mức MEDIUM/LOW.

| Kết luận | Mức | Cảnh báo | Route | Phân tích | Đề xuất sửa |
|---|---|---|---|---|---|
| xác nhận | MEDIUM | 10020 (zap) | `GET /`, `GET /login` | Tìm trong app/medicare không có chỗ nào đặt X-Frame-Options hay CSP frame-ancestors; main.py chỉ có middleware CatchAllErrors, Session, Metrics. Trang có thể bị nhúng trong iframe (clickjacking). | Thêm middleware security headers trong app/medicare/main.py đặt `X-Frame-Options: DENY` (hoặc CSP `frame-ancestors 'none'`) cho mọi response. |
| xác nhận | LOW | 10021 (zap) | `GET /`, `GET /health` | Không có middleware đặt X-Content-Type-Options: nosniff. | Thêm `X-Content-Type-Options: nosniff` qua middleware chung trong app/medicare/main.py. |
| xác nhận | LOW | 10038 (zap) | `GET /login`, `POST /appointments`, `POST /appointments/{appointment_id}/confirm`, `POST /patients`, `POST /patients/{patient_id}/edit` | Không có middleware đặt `X-Content-Type-Options: nosniff` (và CSP) cho /login; thiếu hardening header. | Trong middleware security headers ở app/medicare/main.py thêm `X-Content-Type-Options: nosniff` và CSP chặt cho mọi response. |

</details>

---
<sub>model `claude-sonnet-5-5` · chiến lược `agent` · 119.3 s · 10 lần gọi LLM · 50 lần gọi công cụ · 198787 token vào / 20773 token ra · ≈ $0.6053 · chạm giới hạn: không</sub>
