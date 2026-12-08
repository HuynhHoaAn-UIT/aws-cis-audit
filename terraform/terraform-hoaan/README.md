# Lab audit của Hòa Ân

Chạy từ gốc repo trong PowerShell với AWS profile của tài khoản lab. Mặc định dùng us-east-1. RDS, Secrets Manager và việc lưu log có thể phát sinh phí.

```powershell
cd terraform/terraform-hoaan
terraform init
terraform validate
terraform plan '-out=lab.tfplan'
terraform apply lab.tfplan
```

Kiểm tra ngay sau khi apply, trước khi Lambda remediation gắn khóa KMS vào trail.

```powershell
$region = terraform output -raw region
$db = terraform output -raw db_identifier
$trail = terraform output -raw trail_arn
aws rds describe-db-instances --db-instance-identifier $db --region $region --query 'DBInstances[0].[StorageEncrypted,AutoMinorVersionUpgrade]'
aws cloudtrail get-trail --name $trail --region $region --query 'Trail.KmsKeyId' --output json
aws cloudtrail get-trail-status --name $trail --region $region --query 'IsLogging'
```

Kết quả mong đợi lần lượt là `[true, true]`, `null` và `true`. RDS đạt 3.2.1 và 3.2.2. CloudTrail ghi management events vào S3 dùng SSE-S3, nên trail thiếu customer managed KMS key theo 4.5. Nếu luồng remediation đang bật, nó có thể sửa trail trước lúc kiểm tra.

Terraform tự đọc `nt542.auto.tfvars` và dùng hai subnet của VPC `nt542` cho RDS. Khi dọn lab, RDS sẽ bị xóa mà không tạo snapshot cuối. Bucket có sẵn tiếp tục giữ log sau khi dọn lab.

### Dùng VPC và bucket đã có trong AWS Academy

Truyền `existing_subnet_ids` (ít nhất hai subnet cùng VPC, khác AZ) và `existing_log_bucket` qua biến Terraform. Chỉ dùng bucket riêng của lab: module quản lý bucket policy cho trail, cấu hình SSE-S3 và chặn public access. Bucket được cung cấp bên ngoài vẫn tồn tại sau destroy. Với state từ lần apply lỗi, kiểm tra ID trước khi bỏ liên kết resource bucket cũ khỏi state. Giữ state hiện tại và tạo plan mới.
