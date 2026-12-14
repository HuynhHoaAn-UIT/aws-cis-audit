# AWS CIS Audit · NT542

## Triển khai audit bằng Terraform

[Chạy demo hoặc đặt lịch hằng ngày](terraform/audit-pipeline/README.md) trên hạ tầng có sẵn. Terraform tự đóng gói Lambda, tạo quyền IAM, EventBridge Scheduler, SNS và CloudWatch Logs.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\terraform\audit-pipeline\Start-Audit.ps1
```

Nhập email, duyệt kế hoạch và xác nhận đăng ký SNS lần đầu. Mặc định chạy một lần sau khoảng 3 phút tại `us-east-1`.

## Tự tìm tài nguyên khi chạy theo lịch

Script triển khai Lambda bật `AUDIT_DISCOVERY=true` theo mặc định. Với sự kiện `{"mode":"scheduled"}`, Lambda xét cả 15 control và chỉ gửi một báo cáo cho những tài nguyên đã tìm thấy và đánh giá được. Không có kết quả thì không gửi email. Xem [phạm vi, IAM và cấu hình SNS](docs/discovery.md).

### Chế độ cũ khi tắt discovery

Lambda audit đăng ký 14 tiêu chí CIS và 1 kiểm tra mở rộng. Mặc định chỉ bật `3.2.1,3.2.2,4.5`. Xem [RDS, Monitoring và Security Hub](docs/tri-submission.md) để cấu hình các mục của Minh Trí. Báo cáo HTML/JSON của Thế Anh chỉ tổng hợp sáu mục 4.1, 4.2, 4.10, 5.5, 6.4 và 6.5. Đối chiếu log và email để xem kết quả của các mục còn lại.


Lambda audit dùng entry point **handler.handler** và các module trong **lambda/audit/controls**. Control khai báo **CONTROL_ID**, nhận dữ liệu AWS đã đọc qua **check(resource)** và trả tuple **(control_id, status, resource_id, evidence)**.

## Kiểm thử offline trên Python 3.12

Môi trường test cần Boto3/Botocore. Suite sử dụng dữ liệu tổng hợp, mock SNS/SES và Botocore Stubber. Một builder Python tạo hai ZIP độc lập. Test import các entry point trực tiếp từ ZIP.

~~~powershell
$env:AWS_EC2_METADATA_DISABLED = 'true'
python -B -m unittest discover -s tests -v
~~~

## Cấu hình sáu tiêu chí đã tích hợp

| Thiết lập Lambda | Giá trị và phạm vi |
|---|---|
| Entry point và event | **handler.handler**, event lịch **{"mode":"scheduled"}** |
| **ENABLED_CONTROLS** | **4.1,4.2,4.10,5.5,6.4,6.5** cho sáu tiêu chí. Để chạy cùng control đang dùng, nối các mã này vào danh sách hiện tại. Mặc định cũ là **3.2.1,3.2.2,4.5**. |
| **AUDIT_REGIONS** | Danh sách Region phân cách bằng dấu phẩy. Mặc định lấy các Region đã bật. Kết quả ghi rõ Region được chọn và enabled Region bị loại khỏi scope. |
| **AUDIT_EXPECTED_ACCOUNT** | Account ID kỳ vọng. Deployment script lấy từ account đã kiểm tra của lab. Audit mới đối chiếu STS trước khi đọc tài nguyên. |
| **AUDIT_MANAGEMENT_PORTS** | Danh sách cổng quản trị đã duyệt, phân cách bằng dấu phẩy. SSH 22 và RDP 3389 luôn nằm trong tập kiểm tra. Khi danh mục chưa được khai báo, ingress công khai tới cổng ngoài hai cổng mặc định được ghi nhận là chưa đủ căn cứ. |
| **AUDIT_CLASSIC_ELB** | Tính Classic ELB vào inventory mặc định. Dùng **false** nếu phạm vi được duyệt loại dịch vụ này. |

Script **scripts/Deploy-Nt542Audit.ps1** nhận các tham số **EnabledControls**, **AuditRegions**, **AuditManagementPorts**, **AuditClassicElb** và **TimeoutSeconds**. Chạy sau khi nhóm duyệt deployment. Role mẫu nhận **AuditReadRegions**, gồm các endpoint cần dùng, và **FrontendLogBucketArns**, danh sách ARN bucket được duyệt cho việc đọc metadata. Với CloudFront trên partition thương mại, đưa **us-east-1** vào quyền đọc Logs delivery kể cả khi audit frontend regional ở Region khác. Đối chiếu quyền SNS publish hoặc SES của role được triển khai với cấu hình thông báo hiện có.

**PASS** của automated control áp dụng cho phạm vi đã audit. Phần scope trong log ghi account, partition và Region; **ERROR** thể hiện độ phủ hoặc dữ liệu chưa đủ; một **FAIL** đã xác minh vẫn xuất hiện cùng các coverage gap. Inventory mạng đầy đủ mà không có SG áp dụng được ghi **MANUAL** với số liệu rỗng. Checklist xác minh cho 4.1, 4.10 và 5.5 nằm trong [manual/checklist.md](manual/checklist.md). Report dài dẫn tới CloudWatch Logs theo request ID để đọc đủ các phần evidence.

Mỗi API đọc mới có connect timeout 2 giây, read timeout 3 giây và một lần thử. Inventory dừng gọi API mới khi Lambda còn dưới 9 giây và ghi coverage gap. Với sáu control, một Region cần nhiều lượt đọc cố định cộng thêm lượt theo trail, stage, load balancer, topic và destination. 60 giây có thể chỉ đủ cho lab nhỏ. Cân nhắc bắt đầu ở 180 giây cho scope hẹp sau khi được phép chạy, rồi chọn timeout theo request count và thời gian quan sát được của từng Region.

## Remediation CIS 4.2, 6.4 và 6.5

Entry point **scoped_handler.handler** nhận một CIS và một ARN đã duyệt. Mode mặc định là **audit-only**. **dry-run** trả kế hoạch, còn **remediate** yêu cầu allowlist riêng theo control, xác minh tài nguyên, fresh read và re-audit. [Schema invocation và safety gate](docs/scoped-deployment.md#direct-invocation-và-safety-gate)

### Chuẩn bị triển khai scoped remediation

Dùng [stack CloudFormation riêng](lambda/nt542-scoped-remediation.json) cho từng cặp control–tài nguyên. Event-driven remediation mặc định tắt và dùng opt-in riêng cho writer. [Hướng dẫn triển khai, IAM và ZIP offline](docs/scoped-deployment.md)

## Báo cáo offline cho sáu CIS

CLI tạo Audit Report, Remediation Report và Final Compliance Report dưới dạng HTML và JSON. Remediation Report ghi checklist, thao tác và reviewer cho CIS 4.1, 4.10 và 5.5, cùng kết quả scoped remediation cho CIS 4.2, 6.4 và 6.5.

~~~powershell
python -B scripts/Generate-CisReports.py --input examples/reporting/input.json --output-dir artifacts/reporting
~~~

[Hướng dẫn nhập evidence, reviewer decision và log offline](docs/reporting.md)

Audit và Scoped Remediation Lambda hỗ trợ upload S3 tùy chọn. Mặc định upload tắt. [Vận hành reporting, IAM, tải và xác minh artifact](docs/reporting-operations.md) · [Final integration review](docs/reporting-operations.md#task-3c--final-integration-review)
