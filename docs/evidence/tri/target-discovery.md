# Kiểm tra môi trường deployment — 2026-12-12

Đây là bằng chứng **discovery read-only**, không phải kết quả triển khai/audit.
Không upload code, đổi environment variables, sửa IAM hay gửi SNS.

## Cấu hình repo đã kiểm tra

- `terraform/terraform-hoaan/nt542.auto.tfvars`:
  - region `us-east-1`;
  - VPC ghi chú `vpc-089410078174da838`;
  - subnet `subnet-0ece8162d95a91322`, `subnet-0ca4e29f8f9ba921e`;
  - log bucket `hoaan-cis-logs-20261208160253757000000001`.
- `terraform/terraform-hoaan/main.tf`: tạo module RDS và CloudTrail, **không tạo
  Lambda audit**, không có backend hay account/profile đích cố định.
- `lambda/nt542-audit-role.yaml`: template role; trail dự kiến
  `hoaan-cis-trail`. ARN dùng `${AWS::AccountId}`, không chỉ ra account đã deploy.
- `template.yaml`: `AuditFunctionArn`, `SchedulerRoleArn`, `DbId` là parameter
  do người triển khai cung cấp, không có ARN Lambda cụ thể.
- AWS config local: `default` và `personal` có region `us-east-1`; credentials
  có section `default`; không thấy group profile/role/account đích trong config.
  Không ghi/commit giá trị credential.

## AWS MCP thực sự đang kết nối tới đâu

`STS.GetCallerIdentity` thành công:

```text
Account: 884159967574
Role: arn:aws:sts::884159967574:assumed-role/voclabs/<redacted-session>
```

Các API sau chạy thực tế tại `us-east-1`, không phải mock:

```text
Lambda.ListFunctions: SUCCESS, 3 functions
  MainMonitoringFunction          handler=index.lambda_handler
  cis-audit-lab-web                handler=api.handler
  cis-audit-lab-event-remediation  handler=handler.handler
  (cả 3 dùng role LabRole)

EC2.DescribeSubnets:
  InvalidSubnetID.NotFound:
  The subnet ID 'subnet-0ca4e29f8f9ba921e' does not exist

CloudTrail.DescribeTrails(includeShadowTrails=False):
  SUCCESS, trailList=[]

CloudFormation.DescribeStacks:
  SUCCESS, 1 lab stack
  Không có parameter AuditFunctionArn/DbId/SchedulerRoleArn.
```

## Kết luận và thông tin còn cần

Không có bằng chứng tài khoản đang kết nối là môi trường nhóm. Dữ liệu đọc được
không khớp subnet/trail của repo, cũng không xác định được Lambda audit đích.
Không coi Lambda remediation có cùng tên entry point là Lambda audit của nhóm.
Không tìm toàn bộ region để đoán đích vì repo đã cấu hình rõ `us-east-1`;
kết luận chỉ giới hạn region đó, không khẳng định tài nguyên không tồn tại nơi khác.

Để tiếp tục triển khai và lấy bằng chứng thật cần:

1. **AWS account ID, region, tên hoặc ARN Lambda audit của nhóm**, cùng target
   DB/trail và SNS topic đang dùng (hoặc xác nhận đọc từ cấu hình Lambda đó).
2. **Phiên truy cập hợp lệ tới account ấy**, qua profile/SSO/assume-role hoặc kết
   nối lại AWS MCP; không gửi access key/secret qua chat/GitHub.
3. Quyền đọc cấu hình, cập nhật code/config đúng Lambda, kiểm tra/cập nhật role
   được phép, invoke Lambda và đọc CloudWatch Logs.
4. Chủ email SNS chụp/chuyển tiếp email nhận thật sau invocation; publish accepted
   không tự chứng minh email đã được giao đến inbox.

Sau khi có đích hợp lệ: backup code/config, rà role, deploy ZIP đã test,
bổ sung ENABLED_CONTROLS có giữ mã cũ, invoke scheduled test, đối chiếu request_id
và thu log/email. Không cần thay đổi lịch hay tạo hạ tầng mới để đoán môi trường.
