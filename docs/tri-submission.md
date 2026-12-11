# Huỳnh Minh Trí — RDS và Monitoring

## Phạm vi và nguồn

Phân công: **3.2.3, 3.2.4, 5.3, 5.4, 5.16**, theo CIS AWS Foundations **v7.0.0**.
Thêm **RDS-EXTRA-01** để có 6 control; đây là extension dự án, không phải mã CIS.
Không sử dụng tên/mã lệch trong phiên bản cũ của đồ án cá nhân.

Port từ đồ án `boto3-final` của Huỳnh Minh Trí:
- `boto3/controls/cloudwatch/pipeline.py`, `patterns.py`: ý tưởng kiểm tra
  chuỗi CloudTrail -> Logs -> metric -> alarm -> SNS đã xác nhận.
- `boto3/controls/rds/c3_2_3.py` và `boto3/repairs/rds/c3_2_3.py`:
  deletion protection, chuyển sang mã extension.
- `boto3/audit_core/cis_benchmark.py`: đối chiếu mapping v7.
- 3.2.3/3.2.4 chuyển sang kiểm tra cờ public/Multi-AZ đúng mapping;
  5.16 viết lại để đọc Security Hub, không dùng AWS Config alarm.

Nguồn API và đối chiếu:
- https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_DescribeHub.html
- https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html
- CIS_Amazon_Web_Services_Foundations_Benchmark_v7.0.0.pdf trong đồ án gốc.

## Sáu nhóm đầu ra

| Yêu cầu | File / kết quả |
|---|---|
| controls | `lambda/audit/controls/cis_3_2_3_rds_private.py`, `cis_3_2_4_rds_multi_az.py`, `cis_5_3_root_usage.py`, `cis_5_4_iam_changes.py`, `cis_5_16_security_hub.py`, `rds_extra_01_deletion_protection.py` |
| registry | `lambda/audit/registry.py`, giữ nguyên các control cũ |
| handler | `lambda/audit/handler.py`, `monitoring_inventory.py` |
| report | `lambda/audit/report.py`, thêm đủ tên, giữ SNS/SES |
| remediation | `lambda/remediation/fixes/rds_extra_01_deletion_protection.py`; các control chính review/manual, không tự tạo tài nguyên |
| evidence | `docs/evidence/tri/`, có local test output và hướng dẫn thu bằng chứng thật; **chưa có ảnh CloudWatch/email thật** |

## Ý nghĩa kết quả (không tuyên bố PASS vượt quá bằng chứng)

| Control | Kết quả |
|---|---|
| 3.2.3 | `PubliclyAccessible=True` -> FAIL; False -> MANUAL, cần xem subnet routes, SG và phạm vi region/account |
| 3.2.4 | `MultiAZ=False` -> FAIL; True -> MANUAL (benchmark phân loại Manual; xác nhận applicability/HA) |
| 5.3/5.4 | Pipeline mẫu được kiểm chứng -> MANUAL kèm danh sách filter/alarm/topic; phải review full management-event coverage và yêu cầu Manual |
| 5.3/5.4 | Không có filter trên active multi-region/global-events trail -> FAIL; có custom/broken pipeline -> MANUAL, không suy đoán tương đương |
| 5.16 | DescribeHub có HubArn -> PASS trong region đang audit; ResourceNotFound -> FAIL; InvalidAccess hoặc AccessDenied -> ERROR |
| RDS-EXTRA-01 | DeletionProtection True -> PASS; False -> FAIL |

Thiếu/sai kiểu dữ liệu RDS -> ERROR. Lỗi SDK ở một nhóm -> ERROR cho nhóm đó,
nhóm khác vẫn chạy. Chỉ kiểm tra DB được cấu hình và **region của Lambda**;
không khẳng định đã audit mọi DB/region/tài khoản hay mọi loại Aurora cluster.
Monitoring hiện chỉ hỗ trợ alarm đơn, undimensioned metric, Sum >= 1,
1 evaluation period, actions enabled, có SNS subscription ARN thật.
Không hỗ trợ metric math/composite alarms/external SIEM trong tự động.

`InvalidAccessException` của Security Hub có thể xuất hiện khi chưa bật dịch vụ,
nhưng tài liệu cũng mô tả lỗi quyền: giữ ERROR để tránh kết luận sai.

## Kiểm thử và đóng gói

Python 3.11 trở lên:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python scripts/build_audit_zip.py --output ~/Downloads/aws-cis-audit-tri.zip
```

ZIP có `handler.py`, `registry.py`, `report.py`, `monitoring_inventory.py`,
`controls/` ở root, không có thư mục `lambda/audit/` bọc ngoài.
Boto3/botocore có sẵn trong Python managed runtime của Lambda; không đóng gói
venv hoặc file bí mật. Package chỉ chứa source `.py`. Handler: `handler.handler`.
Không dùng ZIP audit để thay code Lambda remediation.

## Cấu hình sau khi merge (do chủ môi trường thực hiện)

1. Backup phiên bản/cấu hình Lambda hiện tại, publish version trước khi thay code.
2. Upload ZIP audit vào đúng Lambda của nhóm; giữ handler `handler.handler`.
3. Giữ `DB_ID`, `TRAIL_ARN`, `AUDIT_TOPIC_ARN` (hoặc SES `SENDER`/`RECIPIENT`).
   `AWS_REGION` do Lambda cung cấp, **không tự khai báo biến reserved này**.
4. Bổ sung vào `ENABLED_CONTROLS` (giữ mọi mã nhóm đang bật):
   `3.2.3,3.2.4,5.3,5.4,5.16,RDS-EXTRA-01`.
   Ví dụ đủ 9 mã hiện tại:
   `3.2.1,3.2.2,4.5,3.2.3,3.2.4,5.3,5.4,5.16,RDS-EXTRA-01`.
5. Rà lại quyền đọc cho RDS, CloudTrail, Logs metric filters, CloudWatch alarms,
   SNS subscriptions, Security Hub. Giữ quyền publish SNS/send SES và ghi Logs
   đang có. Không gắn quyền remediation vào audit role.
6. Test event `{"mode":"scheduled"}`. Xem `audit_started`, `control_result`,
   `audit_summary`, `sns_accepted`/`ses_accepted`; đối chiếu request_id.
7. Chạy lần hai để xác nhận audit không thay đổi tài nguyên. Theo dõi duration:
   inventory nhiều alarm có thể cần điều chỉnh timeout, không sửa lịch trong repo.
8. Nếu có lỗi, rollback Lambda về version/code và biến môi trường đã backup.

Default ENABLED_CONTROLS cũ **không đổi**: merge chưa bật dịch vụ mới.
EventBridge rules/Scheduler và Terraform không đổi. Những event CloudWatch/Logs
đã có rule trong repo nay được handler route vào monitoring; Security Hub kiểm
tra qua scheduled run. Scheduled run tiếp tục kiểm tra mọi nhóm đã bật.

### Sinh policy baseline bằng công cụ chính thức

Không cấp AdministratorAccess hay dùng policy tự đoán. Lệnh sau phân tích code
local, không upload/apply policy. Chạy từ repo sau khi cài `uv`;
thêm `--region` và `--account` theo **môi trường thực tế**, không lấy account giả
trong unit tests. Đã kiểm tra CLI hỗ trợ Python và các cờ sau bằng `--help`.

```bash
uvx iam-policy-autopilot@latest generate-policies \
  "$PWD/lambda/audit/handler.py" \
  "$PWD/lambda/audit/monitoring_inventory.py" \
  "$PWD/lambda/audit/report.py" \
  "$PWD/lambda/audit/controls/cis_4_5_cloudtrail_kms.py" \
  --service-hints rds cloudtrail logs cloudwatch sns ses securityhub kms \
  --pretty
```

Review kết quả vì client/paginator động có thể cần tinh chỉnh. Scope resource ARNs
theo đúng DB/trail/log groups/topics/Hub của nhóm, xem API authorization reference
cho các list operation không hỗ trợ resource-level. Không chạy `--upload-policies`
trong quy trình nộp bài này.

### Remediation có kiểm soát

Control 3.2.3 có thể gián đoạn kết nối khi sửa public access; Multi-AZ/Security Hub
có thể phát sinh phí. Monitoring phụ thuộc log group/topic và mẫu quản trị.
Không tự động chỉnh các cấu hình đó khi chưa có chính sách/duyệt của nhóm.

Helper extension deletion protection **không được nối vào**
`lambda/remediation/handler.py` hiện hữu (handler đó chỉ sửa CloudTrail KMS).
Để dùng, chủ môi trường gọi `fixes.rds_extra_01_deletion_protection.apply` từ
package remediation với client RDS, DB identifier và `owner_tag_value` rõ ràng.
DB phải có tag `AuditOwner=<owner_tag_value>`. Mặc định `dry_run=True`;
chỉ khi duyệt thay đổi mới truyền `dry_run=False`. Helper đọc lại để trả
`fixed` hoặc `pending`, không khẳng định thành công trước khi xác minh.
Quyền sửa chỉ đặt trên remediation role riêng, không audit role.

## Bằng chứng chưa hoàn tất

Kiểm thử local không chứng minh Lambda/cloud/email đang hoạt động.
Không triển khai AWS vì không có account/region/Lambda đích do chủ nhóm xác định.
Không tái sử dụng ảnh từ đồ án cũ để giả chứng minh phiên bản này.
Xem checklist tại `docs/evidence/tri/README.md` để bổ sung sau deployment.
