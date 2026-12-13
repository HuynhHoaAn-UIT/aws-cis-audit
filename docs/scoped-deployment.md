# Chuẩn bị triển khai scoped remediation · TASK 2C và 2D

Mỗi stack CloudFormation gắn một control với một tài nguyên trong account và Region của stack. Dùng tên Lambda riêng cho stack đọc và stack writer. Các cấu hình trong examples dùng tài nguyên tổng hợp. ZIP remediation có `scoped_handler.handler` cho CIS 4.2, 6.4 và 6.5 và `handler.handler` cho CIS 4.5 và SES template hiện có.

## Chế độ và IAM

| Mode | Quyền config-write | EventBridge |
|---|---|---|
| audit-only | Không cấp | Tắt mặc định. Dùng **EnableAuditEvents=true** để bật đọc theo event. |
| dry-run | Không cấp | Tắt mặc định. Dùng **EnableAuditEvents=true** để bật đọc và lập kế hoạch theo event. |
| remediate | Quyền theo control và ARN | Invoke trực tiếp vẫn dùng được. Rule và quyền invoke EventBridge chỉ được tạo khi **EnableRemediationEvents=true** và **EnableAuditEvents=false**. |

Template tạo execution role riêng, log group 30 ngày và Lambda Python 3.12 gọi **scoped_handler.handler**. ARN tài nguyên lấy account và Region từ stack, cùng đúng một TrailName hoặc SecurityGroupId. CloudFormation từ chối cấu hình cả hai mục tiêu, cả hai cờ EventBridge, hoặc writer opt-in ngoài mode remediate. Stack 6.4 writer còn cần danh mục cổng và xác nhận review đường quản trị.

| Vai trò hoặc control | Action | Resource |
|---|---|---|
| 4.2 đọc | cloudtrail:GetTrail | ARN trail đúng account và Home Region |
| 4.2 writer | cloudtrail:UpdateTrail | Chính ARN trail của 4.2 |
| 6.4 và 6.5 đọc | ec2:DescribeSecurityGroups, ec2:DescribeSecurityGroupRules, ec2:DescribeNetworkInterfaces, ec2:DescribeVpcs | Resource=* theo yêu cầu Describe, kèm aws:RequestedRegion của stack |
| 6.4 writer | ec2:RevokeSecurityGroupIngress | Chính ARN SG của 6.4 |
| 6.5 writer | ec2:RevokeSecurityGroupIngress, ec2:RevokeSecurityGroupEgress | Chính ARN SG của 6.5 |
| Mọi mode | logs:CreateLogStream, logs:PutLogEvents | Stream trong log group của function |
| Notification tùy chọn | sns:Publish hoặc ses:SendEmail | Topic cùng account và Region, hoặc SES identity với điều kiện sender và recipient |
| Người vận hành | lambda:InvokeFunction | ScopedFunctionArn của đúng stack được duyệt qua policy người gọi |
| EventBridge đã bật đúng mode | lambda:InvokeFunction | Resource policy của function, principal events.amazonaws.com và SourceArn của đúng rule |

STS GetCallerIdentity dùng danh tính của execution role để xác minh scope. IAM giới hạn UpdateTrail theo trail ARN và revoke theo ARN security group. Code kiểm tra từng payload để gửi đúng cờ validation hoặc rule ID. [AWS STS](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html) · [AWS CloudTrail IAM](https://docs.aws.amazon.com/service-authorization/latest/reference/list_cloudtrail.html) · [AWS EC2 IAM](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html)

## Direct invocation và safety gate

Người có quyền invoke dùng một control và một ARN. Ví dụ tổng hợp dưới đây dùng cho direct invocation.

~~~json
{
  "operation": "cis-remediation",
  "control_id": "4.2",
  "resource_arn": "arn:aws:cloudtrail:us-east-1:111111111111:trail/test-trail"
}
~~~

| Biến môi trường | Phạm vi |
|---|---|
| `REMEDIATION_MODE` | `audit-only` mặc định. `dry-run` lập kế hoạch. `remediate` kiểm tra mới trước khi ghi, rồi re-audit. Mode hoặc payload sai bị `BLOCKED`. |
| `REMEDIATION_ACCOUNT`, `REMEDIATION_PARTITION`, `REMEDIATION_REGIONS` | Account, partition và danh sách Region phân cách bằng dấu phẩy đã duyệt. Handler đối chiếu STS. |
| `REMEDIATION_42_TRAIL_ARNS`, `REMEDIATION_64_SECURITY_GROUP_ARNS`, `REMEDIATION_65_SECURITY_GROUP_ARNS` | Allowlist ARN chính xác cho từng control. |
| `AUDIT_MANAGEMENT_PORTS`, `REMEDIATION_64_ACCESS_REVIEW_ARNS` | Danh mục cổng phân cách bằng dấu phẩy và ARN có review đường quản trị dự phòng hoặc fixture chưa dùng. 6.4 luôn xét thêm SSH 22 và RDP 3389. |
| `REMEDIATION_TOPIC_ARN` hoặc `SENDER`/`RECIPIENT` | Topic SNS cùng account và partition, hoặc SES plain text của nhóm. |

- **4.2** đọc trail tại Home Region, xác minh ARN và loại trừ organization trail. Lần ghi chỉ gửi `EnableLogFileValidation=True`. Re-audit kiểm cờ validation và cấu hình trail còn lại. Xác minh log digest là bước riêng.
- **6.4** đối chiếu grouped permissions với per-rule inventory, tìm ingress từ `::/0` trùng danh mục cổng quản trị, kiểm tra review đường quản trị và inventory ENI rỗng. Re-audit kiểm rule hợp lệ còn nguyên, gồm IPv4 và egress.
- **6.5** xác minh default SG, VPC và owner. Phân trang ENI gồm ENI do dịch vụ quản lý. Thu hồi từng nhóm rule ID chính xác theo chiều. Trước lần ghi tiếp theo, đọc lại rule và kiểm ENI mới xuất hiện.
- Account, partition hoặc Region sai, owner thiếu, API trả thiếu trang, token lặp và drift chặn lần ghi liên quan. SDK thử mỗi request tối đa một lần. Writer giới hạn 100 trang mỗi inventory và cần ít nhất 30 giây trước mỗi write để còn thời gian re-audit.

Kết quả có `before`, `expected`, `planned_actions`, `executed_actions`, `safety_gate`, `after`, `reaudit`, AWS request ID và `notification`. `NOOP` và `PLANNED` ghi kết quả read-only. `REMEDIATED` cần trạng thái đã xác minh. `PARTIAL` giữ thao tác đã thực hiện và việc còn lại. `FAILED` ghi finding còn tồn tại sau re-audit. `NOT_VERIFIED` thể hiện thiếu căn cứ xác nhận trạng thái sau. Write timeout có thể đi cùng `REMEDIATED` nếu fresh read xác nhận trạng thái đích.

CloudWatch giữ evidence theo request ID. Thông báo quá lớn dùng bản tóm tắt và request ID để tra lại. `ACCEPTED` xác nhận SNS/SES đã nhận yêu cầu gửi. [Vận hành báo cáo và cài đặt S3](reporting-operations.md)

## Routing matrix

Rule trên default bus lọc AWS API Call via CloudTrail theo account, Region, dịch vụ, API và mục tiêu. Adapter chuẩn hóa thành một control và một ARN. Mode, cờ opt-in và allowlist chỉ lấy từ cấu hình Lambda. Handler writer yêu cầu đúng một ARN trong allowlist của control, xác minh account, partition và Region, rồi kiểm tra STS. Fix đọc lại cấu hình để xác nhận finding còn tồn tại và đạt các gate trước khi ghi.

| CIS | Source | API kích hoạt xử lý | Mục tiêu |
|---|---|---|---|
| 4.2 | aws.cloudtrail | CreateTrail, UpdateTrail | requestParameters.name đúng tên hoặc ARN trail tại Home Region |
| 6.4 | aws.ec2 | AuthorizeSecurityGroupIngress, ModifySecurityGroupRules | requestParameters.groupId đúng SG của stack |
| 6.5 | aws.ec2 | AuthorizeSecurityGroupIngress, AuthorizeSecurityGroupEgress, ModifySecurityGroupRules | requestParameters.groupId đúng SG của stack, có xác minh default SG và VPC khi đọc |

Adapter từ chối event lỗi, request thiếu target, payload mâu thuẫn, event quá một giờ hoặc lệch đồng hồ tương lai trên hai phút. recipientAccountId và readOnly được kiểm tra khi hiện diện. Nếu thiếu, adapter vẫn đối chiếu scope của envelope và giới hạn danh sách API. [Trường CloudTrail record](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)

Adapter bỏ qua event từ execution role của scoped function và các role trong AdditionalWriterRoleArns. Khi triển khai observer, truyền ARN thực tế của mọi scoped writer cùng account, phân cách bằng dấu phẩy. Adapter kiểm tra session issuer ARN lẫn STS assumed-role. Các API revoke nằm ngoài rule. [CloudTrail userIdentity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) · [EventBridge resource policy](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html)

Routed event ghi evidence vào CloudWatch Logs. Writer event đã thử ghi có thể gửi SNS/SES theo cấu hình. Lỗi gửi được ghi riêng sau re-audit. Replay đã compliant trả NOOP và không gửi lại email writer theo event. Invoke trực tiếp tiếp tục gửi theo cấu hình hiện tại.

EventBridge có tối đa hai lần thử giao lại và tuổi giao event một giờ. Delivery phụ thuộc trail đang thu management event. Scheduled audit chỉ đọc và vẫn bao phủ thay đổi không có event phù hợp, ví dụ default SG tạo gián tiếp khi tạo VPC. [AWS EventBridge CloudTrail](https://docs.aws.amazon.com/eventbridge/latest/ref/events-ref-cloudtrail.html) · [Retry policy](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-events-rule-retrypolicy.html)

## Concurrency, duplicate và replay

- Writer giữ reserved concurrency bằng 1 theo function. Chốt trong tiến trình ngăn hai lần gọi writer cùng vào chuỗi fresh read, ghi và re-audit, kể cả khi một lần gọi là direct invocation. Chốt được nhả trước khi gửi notification.
- Cache theo CloudTrail eventID, control và ARN giữ tối đa 1.024 event trong một execution environment. Instance mới có thể nhận lại cùng event. Fresh read sẽ trả NOOP nếu đã compliant, hoặc tính lại phần việc còn lại nếu lần trước PARTIAL và gate vẫn đạt. Cơ chế này không bảo đảm exactly-once. [AWS Lambda asynchronous invocation](https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-error-handling.html)
- Reserved concurrency giới hạn từng function. Chỉ dùng một writer cho cùng ARN và điều phối riêng nếu 4.2 và 4.5 cùng tác động một trail. Các thao tác AWS từ function khác hoặc người vận hành vẫn có thể thay đổi resource giữa fresh read và write.
- Quota và quyền AWS Academy Learner Lab phải xác minh theo account và Region. AWS yêu cầu giữ lại 100 concurrency chưa reserve, nên writer cần ít nhất một slot có thể reserve ngoài phần đó. Nếu lab thiếu quota hoặc không cho cấp reserved concurrency, giữ stack ở audit-only hoặc dry-run. Không bỏ giới hạn concurrency để bật writer. [AWS reserved concurrency](https://docs.aws.amazon.com/lambda/latest/dg/configuration-concurrency.html)

## Chuẩn bị gói offline

Từ gốc repo, dùng một cấu hình fixture trong thư mục examples. Ví dụ dưới đây chỉ tạo gói local.

~~~powershell
python -B scripts/build_lambda_zip.py --target audit --output artifacts/audit.zip
python -B scripts/build_lambda_zip.py --target remediation --output artifacts/remediation.zip
$scopedPackage = Join-Path $env:TEMP 'nt542-scoped-65'
.\scripts\New-Nt542ScopedDeployment.ps1 -Configuration .\examples\scoped-remediation-6-5-dry-run.json -OutputDirectory $scopedPackage
~~~

Hai script PowerShell gọi cùng builder Python và chấp nhận `-PythonExe` để chọn Python 3.12. Scoped script tạo remediation.zip, parameters.json và deployment-manifest.json. ArtifactKey chứa SHA-256 của ZIP. [Template CloudFormation](../lambda/nt542-scoped-remediation.json) dùng dữ liệu trong parameters.json. Sau khi được cấp quyền triển khai AWS riêng, kiểm tra checksum trước khi đưa ZIP vào bucket hiện có cùng Region, đúng ArtifactKey trong manifest. Tạo stack bằng tên function riêng cho từng control, tài nguyên và mode. Xác minh quyền tạo IAM role, log group, Lambda và rule đã duyệt. Người invoke cần policy riêng trên ScopedFunctionArn tương ứng. [Chạy regression offline trên Python 3.12](../README.md#kiểm-thử-offline-trên-python-312)

### Bật và tắt writer theo event sau khi được cấp quyền AWS

1. Xác minh ARN, role, quota và điều kiện riêng của control. Chạy dry-run để đối chiếu finding và hành động dự kiến. Cấu hình các scoped writer role cùng account trong AdditionalWriterRoleArns. Execution role của chính stack được tự thêm vào danh sách chặn event.
2. Để chuẩn bị gói writer theo event, đặt **ExecutionMode=remediate**, **EnableAuditEvents=false**, **EnableRemediationEvents=true**. [Ví dụ writer 4.2](../examples/scoped-remediation-4-2-event-writer.json) dùng dữ liệu tổng hợp. Kiểm tra trường eventbridge_remediation và checksum trong manifest trước khi review stack.
3. Để tắt riêng đường event, đặt **EnableRemediationEvents=false** và áp dụng bản cập nhật stack đã phê duyệt. Cấu hình tắt loại bỏ rule và quyền invoke EventBridge. Direct invocation vẫn theo mode của stack. Để dừng cả quyền config-write, chuyển **ExecutionMode** sang **audit-only** hoặc **dry-run**. Xác nhận các invocation đã bắt đầu trước lúc tắt đã kết thúc.

### Giới hạn và tương thích

- Scheduled audit, template EventBridge audit và CIS 4.5 tiếp tục theo cấu hình nhóm. Stack mới có lifecycle riêng.
- Runtime AWS, trail delivery, quyền tạo role, chính sách bucket và reserved concurrency chưa xác minh. ZIP và các case retry, replay, partial failure, notification failure được kiểm thử offline.
- Nhánh Trí sửa dispatch monitoring/Security Hub và target trong audit handler, danh sách control trong registry và tên hiển thị trong report. Khi hợp nhất, giữ scope và rule của 5.3/5.4 cùng các group và tên thêm trong TASK 2A/2B, rồi chạy cả hai suite. Stack, adapter và script TASK 2C nằm ngoài ba file giao nhau.
