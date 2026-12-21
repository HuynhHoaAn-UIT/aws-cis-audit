# Hạ tầng Terraform kiểm thử 6 Control CIS v7.0.0 — Huỳnh Minh Trí

Module Terraform này triển khai hạ tầng lab tương thích **AWS Academy Learner Lab (`LabRole`)** (không tạo mới IAM Role/Policy) để kiểm thử đầy đủ 6 tiêu chí CIS AWS Foundations Benchmark v7.0.0:

| Nhóm | Mã CIS | Yêu cầu | Vòng 1 (`hardened = false`) | Vòng 2 (`hardened = true`) |
| --- | :---: | --- | --- | --- |
| **RDS** | `3.2.3` | RDS instances are not publicly accessible | `publicly_accessible = true` (**FAIL**) | `publicly_accessible = false` (**MANUAL/Đạt cờ**) |
| **RDS** | `3.2.4` | RDS uses Multi-AZ deployment | `multi_az = false` (**FAIL**) | `multi_az = true` (**MANUAL/Đạt cờ**) |
| **KMS** | `4.6` | Customer-created symmetric CMK rotation enabled | `enable_key_rotation = false` (**FAIL**) | `enable_key_rotation = true` (**PASS**) |
| **Monitoring** | `5.3` | Root account activity is monitored | Chưa có Metric Filter & Alarm (**FAIL**) | Đủ Filter + Alarm + SNS (**MANUAL/Đạt pipeline**) |
| **Monitoring** | `5.4` | IAM policy changes are monitored | Chưa có Metric Filter & Alarm (**FAIL**) | Đủ Filter + Alarm + SNS (**MANUAL/Đạt pipeline**) |
| **Monitoring** | `5.10` | Security group changes are monitored | Chưa có Metric Filter & Alarm (**FAIL**) | Đủ Filter + Alarm + SNS (**MANUAL/Đạt pipeline + trigger thật**) |

## Hướng dẫn chạy từng bước trên AWS Academy Learner Lab

### 1. Chuẩn bị file biến
```bash
cd terraform/terraform-tri
cp tri.auto.tfvars.example tri.auto.tfvars
# Sửa trường email trong tri.auto.tfvars thành email thật của bạn
```

### 2. Vòng 1 — Dựng tài nguyên ở trạng thái FAIL (`hardened = false`)
```bash
terraform init
terraform plan -out=round1.tfplan
terraform apply round1.tfplan
```
* Mở Gmail bấm **Confirm subscription** cho SNS Topic `nt542-tri-cis-monitoring-alerts`.
* Chạy pipeline audit ở [../audit-pipeline](../audit-pipeline/README.md) với `lab_mode = true` để thu ảnh bằng chứng **Vòng 1 (FAIL)** cho cả 6 control.

### 3. Vòng 2 — Bật cấu hình khắc phục (`hardened = true`)
Sửa `hardened = true` trong `tri.auto.tfvars` (hoặc truyền `-var="hardened=true"`):
```bash
terraform plan -var="hardened=true" -out=round2.tfplan
terraform apply round2.tfplan
```
* Chạy lại pipeline audit để thu ảnh bằng chứng **Vòng 2 (đã khắc phục)**.
* **Demo cảnh báo thật cho CIS 5.10:** vào AWS Console → VPC → Security Groups → thêm rồi xóa 1 inbound rule nháp trên SG `nt542-tri-cis-db-sg` → đợi 3–5 phút để thấy CloudWatch Alarm `nt542-tri-cis-security-group-changes-alarm` chuyển sang `ALARM` và gửi email cảnh báo thật qua SNS.

### 4. Dọn dẹp tài nguyên sau khi chụp đủ ảnh (bắt buộc để tiết kiệm credit Learner Lab)
```bash
terraform destroy -var="hardened=true"
```
