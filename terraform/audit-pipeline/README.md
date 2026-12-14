# Dựng pipeline AWS CIS Audit

Chạy từ **bản clone đầy đủ** của repo. Cần Terraform 1.7 đến trước 2.0 và phiên đăng nhập AWS hợp lệ. Tài khoản triển khai cần quyền tạo tài nguyên trong module, tạo hai IAM role và `iam:PassRole`. Lab hạn chế IAM có thể chặn bước này. Nếu có nhiều AWS profile, chọn đúng `AWS_PROFILE` trước khi chạy.

## Demo trên Windows

Từ thư mục gốc repo, chạy lệnh sau trong PowerShell.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\terraform\audit-pipeline\Start-Audit.ps1
```

1. Nhập email nhận kết quả, kiểm tra tài khoản và kế hoạch rồi gõ `yes` nếu đúng.
2. Mở thư AWS SNS và bấm **Confirm subscription** ngay lần đầu, trước khi lịch chạy. Nếu xác nhận muộn, chạy lại lệnh để đặt lịch mới.
3. Mặc định Scheduler gọi Lambda một lần khoảng 3 phút sau khi tạo bộ đếm. Xem giờ UTC ở output `schedule`. Mở email báo cáo và đối chiếu request ID với CloudWatch Logs tại `/aws/lambda/nt542-audit-pipeline` trong `us-east-1`. Tìm `audit_summary`, `sns_accepted`, `discovery_gap` hoặc `notification_skipped`. SNS nhận bản tin chưa đảm bảo thư đã vào inbox.

Mỗi lần chạy script ở chế độ demo sẽ đặt lại lịch một lần. Có thể thêm `-DelayMinutes 5`, `-Region ap-southeast-1` hoặc `-Email admin@example.com`. Dùng `-Mode daily` để thay lịch demo bằng lịch hằng ngày của repo, hiện là 15h Việt Nam. Hai chế độ dùng chung một schedule.

## Dùng Terraform trực tiếp

Trong thư mục này, chạy `terraform init` và `terraform apply`. Terraform hỏi email nếu chưa đặt `TF_VAR_email`. Khi cần quay lại demo, dùng `terraform apply -replace="time_static.demo[0]"`. Một lần apply thường giữ nguyên thời điểm cũ. Dùng `terraform apply -var="mode=daily"` để chuyển sang lịch hằng ngày. Giữ nguyên tham số cho những lần apply sau nếu muốn giữ chế độ đó.

## Phạm vi

- Terraform đọc [daily_audit.yaml](../../eventbridge/daily_audit.yaml), đóng gói toàn bộ file Python của [Lambda audit](../../lambda/audit) và [reporting](../../reporting), rồi cập nhật Lambda khi mã thay đổi. Không cần cài Python, tạo ZIP, copy code hoặc tạo rule thủ công.
- Scheduler gọi Lambda với `mode=scheduled`. Lambda xét các control trong registry cho tài nguyên tồn tại và gửi bản tổng hợp SNS khi có kết quả. Không có bằng chứng hợp lệ thì không gửi thư. Xem [quy tắc discovery](../../docs/discovery.md).
- Mặc định audit Region triển khai và CloudFront toàn cầu. Muốn quét thêm Region, tạo `scope.auto.tfvars` với `audit_regions = ["us-east-1", "us-west-2"]`. Danh sách này thay thế phạm vi mặc định. Chọn một Region cho demo nhanh.
- Module tự dựng IAM, log group lưu 14 ngày, SNS và Scheduler. Không dựng RDS hay CloudTrail; mặc định chỉ audit. Khi bật `enable_cis_4_5_remediation=true`, module tạo thêm EventBridge Rule và Lambda Remediation riêng cho một CloudTrail được phê duyệt. Lịch cũ do stack khác quản lý vẫn có thể chạy riêng.
- Giữ file state ở nơi an toàn và dùng lại cùng thư mục khi cập nhật. State có địa chỉ email. Không commit state hay credential. Để gỡ riêng pipeline, chạy `terraform destroy` trong thư mục này với cùng email và Region. Thao tác cũng xóa log group của demo. Việc chạy trên AWS có thể phát sinh phí.

## Kiểm thử offline

Sau `terraform init`, chạy `terraform validate` và `terraform test`. Bộ test giả lập AWS và đồng hồ, dùng provider archive thật để tạo ZIP.

## Optional CIS 4.5 Auto-Remediation

The default deployment is **audit-only**. To enable the explicit single-trail flow, supply an approved trail ARN and an existing enabled customer-managed KMS key ARN in the SAME AWS account and Region:

```powershell
cd D:\\aws-cis-audit\\terraform\\audit-pipeline
terraform plan -var="email=YOUR_EMAIL" -var="enable_cis_4_5_remediation=true" -var="remediation_trail_arn=arn:aws:cloudtrail:us-east-1:ACCOUNT:trail/TRAIL" -var="remediation_kms_key_arn=arn:aws:kms:us-east-1:ACCOUNT:key/KEY_ID"
# Review plan, then apply with the SAME variables.
```

Flow: EventBridge Scheduler invokes Audit Lambda → Audit discovers an exact CIS 4.5 `KmsKeyId is empty` FAIL for the allowlisted trail → Audit publishes `custom.cis.audit` event → EventBridge rule invokes a separate remediation Lambda → Lambda verifies the approved trail and KMS key, calls `UpdateTrail`, reads back the key, and reports via the existing SNS topic.

No event is emitted for PASS, ERROR, manual controls, unknown trails, or a different FAIL reason. The remediation Lambda is idempotent: a trail that already has a KMS key is not modified. IAM is restricted to the approved trail, key and SNS topic.

**Important:** Enabling this creates a real configuration writer. Confirm the KMS key's policy permits CloudTrail usage and test on a dedicated trail before production. This does not repair RDS controls and does not claim all CIS controls are auto-remediated.
