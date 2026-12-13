# Báo cáo CIS offline · TASK 3A

Reporting Engine nhận một bộ dữ liệu đã được duyệt và sinh Audit Report, Remediation Report và Final Compliance Report dưới dạng HTML và JSON. Cả ba báo cáo luôn có CIS 4.1, 4.2, 4.10, 5.5, 6.4 và 6.5. Remediation Report hiển thị hướng dẫn và hồ sơ reviewer cho ba tiêu chí Manual, cùng lịch sử thao tác theo tài nguyên cho ba tiêu chí Automated.

## Chạy với dữ liệu tổng hợp

~~~powershell
python -B scripts/Generate-CisReports.py --input examples/reporting/input.json --output-dir artifacts/reporting
python -B -m unittest discover -s tests -p test_cis_reporting.py -v
~~~

CLI dùng thư viện chuẩn Python 3.12. Các tệp mẫu mô tả thao tác và bằng chứng hư cấu. Với bộ dữ liệu thực đã được duyệt, dùng thư mục đầu ra riêng để giữ các tệp mẫu. CLI tạo hoặc ghi đè sáu tệp có tên cố định trong thư mục đầu ra.

Lệnh tạo ba cặp HTML/JSON trong thư mục đầu ra. Mở **audit-report.html**, **remediation-report.html** hoặc **compliance-report.html** cục bộ. Giữ input và evidence fixture trong repository để tái tạo.

## Hợp đồng đầu vào phiên bản 1

Dùng [input.json mẫu](../examples/reporting/input.json) làm mẫu cho một run. Điền `schema_version=1`, `run_id` và `scope` gồm `account`, `partition`, `regions`. Gắn `synthetic=true` cho mọi fixture. `resource_targets` là map tùy chọn từ CIS ID đến danh sách ID hoặc ARN chính xác. Có thể dùng `scope.resources` chung và ghi đè theo control. Danh sách resource rỗng thể hiện inventory của toàn bộ Region đã khai báo. Với scope theo resource, phạm vi trong audit, case, evidence và review phải khớp danh sách đã khai báo. Mọi timestamp phải có múi giờ và được chuẩn hóa về UTC.

| Trường | Nội dung |
|---|---|
| `audit.before` / `audit.after` | `observed_at` và `rows` gồm tối đa một kết quả tổng hợp cho mỗi CIS, với `control_id`, `scope`, `status`, `actual`, `expected`, `findings` và `coverage_gaps`. Có thể kèm `resource_id`, `request_id` và `remediation`. |
| `manual[]` | Một hồ sơ theo control và scope. Dùng `actions`, `evidence`, `verification` và `review` để ghi từng bước của quy trình. |
| `automated[]` | Kết quả scoped handler, thêm `observed_at` và giữ `request_id`. Có thể trỏ tới log theo invocation. |

Mỗi pha audit và mỗi bản ghi automated có thể dùng `log_file`, `request_id`, `observed_at` thay cho dữ liệu đã chuẩn hóa. CLI đọc JSONL, mảng JSON hoặc CloudWatch export có `events[].message`. File log và evidence dùng đường dẫn tương đối nằm trong thư mục manifest. Import ghép đủ các phần log theo request và tài nguyên, giữ coverage gap khi không thể khôi phục, và ghép notification theo request ID. Lambda hiện có ghi các trường này trong [audit handler](../lambda/audit/handler.py) và [scoped remediation handler](../lambda/remediation/scoped_handler.py).

## Ghi manual remediation

1. Lưu kết quả audit ban đầu, bao gồm các finding, cấu hình quan sát được, cấu hình yêu cầu và phạm vi đã kiểm. Đọc các bước Console, điều kiện an toàn và checklist trong Remediation Report hoặc [manual/checklist.md](../manual/checklist.md).
2. Sau khi quản trị viên thực hiện một thao tác đã được duyệt, ghi `actions[]` với `operator`, `performed_at`, `description`. Đưa bản xuất evidence đã duyệt vào thư mục cục bộ cạnh manifest và tính SHA-256 trên đúng byte file. Mỗi `evidence[]` có `id`, `path`, `sha256` chữ thường, `control_id`, `scope`, `phase` là `before` hoặc `after`, `observed_at` và `checks` là các mục mà file hỗ trợ. `Get-FileHash -Algorithm SHA256 -LiteralPath <file>` có thể dùng để đối chiếu hash.
3. Ghi `verification` với `status` là `PASS`, `FAIL` hoặc `NOT_VERIFIED`, `observed_at`, `evidence` tham chiếu evidence sau, và `remaining_findings`. `PASS` cần danh sách còn mở rỗng. `FAIL` cần finding còn mở cụ thể.
4. Reviewer đối chiếu evidence ngoài công cụ và ghi `review` gồm `control_id`, `scope`, `reviewer`, `reviewed_at`, `decision`, `reason`, `checklist`, `evidence`. Mỗi tham chiếu dùng `{ "sha256": "..." }` hoặc `{ "id": "...", "sha256": "..." }`. Quyết định liên kết evidence trước và toàn bộ evidence sau dùng để kiểm tra lại. Trạng thái `PASS` cần tất cả mục trong checklist control được đối chiếu với evidence sau.

| CIS | Evidence cần đối chiếu |
|---|---|
| 4.1 | Bảng các Region, cấu hình và trạng thái trail, management Read/Write, object log thực tế theo Region trong S3. [AWS CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-create-and-update-a-trail-by-using-the-console.html) |
| 4.10 | Danh sách frontend, cấu hình access logging theo dịch vụ, quyền ghi/read tại đích, log được khớp với request thực của từng frontend áp dụng. [CloudFront v2](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/standard-logging.html), [ALB](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/enable-access-logging.html), [NLB](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/load-balancer-access-logs.html), [API Gateway REST](https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-access-logging.html), [API Gateway HTTP](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-logging.html) |
| 5.5 | Delivery CloudTrail, đủ `CreateTrail`, `UpdateTrail`, `DeleteTrail`, `StartLogging`, `StopLogging`, metric và alarm, SNS subscription confirmed hoặc đích tương đương, evidence thông báo end-to-end. [CloudWatch metric filter](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CreateMetricFilterProcedure.html) |

Trạng thái Manual đi từ `NOT_STARTED` hoặc `ACTION_REQUIRED` đến `IN_PROGRESS` khi có thao tác, rồi `PENDING_REVIEW` khi đã kiểm tra lại và còn chờ reviewer. `VERIFIED` yêu cầu hồ sơ thao tác và reviewer `PASS` hợp lệ. Với một control đạt ngay và không có thao tác, trạng thái workflow là `NOT_STARTED` và compliance có thể là `PASS` theo reviewer đã xác minh. Quyết định `FAIL` đã liên kết evidence ghi `FAILED` và giữ finding còn mở. Hồ sơ thiếu hoặc không nhất quán khi xin xác minh được ghi `NOT_VERIFIED` cùng lý do.

## Đọc kết quả Automated và Compliance

- Mỗi operation ghi mode, finding, before, expected, safety gate, planned/executed actions, after, re-audit và notification. Trạng thái gửi được hiển thị cùng operation. `REMEDIATED` cần mode `remediate`, thao tác đã ghi, after state và re-audit `PASS`.
- Compliance `PASS` của Automated dựa trên audit đầy đủ đúng account, partition, tập Region và resource scope khai báo. Kết quả per-resource có thể xác nhận thao tác cụ thể. Một Region bị thiếu hoặc kết quả dry-run giữ nguyên trạng thái chưa xác minh hoặc finding đã ghi.
- `RESOLVED` cần finding trước và xác minh sau đúng scope. `STILL_OPEN` ghi finding được xác nhận lại. `NOT_COMPARABLE` cho biết thiếu mốc thời gian hoặc độ phủ để so sánh.
- Các artifact thiếu, scope hẹp và notification lỗi có lý do riêng. Việc gộp replay chỉ áp dụng các bản ghi nhận dạng được từ nguồn đã nhập. Tác vụ này giữ nguyên scheduled audit, EventBridge và SNS/SES hiện có.

## Upload riêng và provenance

CLI kiểm tra SHA-256, timestamp và liên kết scope. Danh tính reviewer trong JSON được gắn nhãn `SELF_ASSERTED` và `authenticated_approval=false`. Quyết định của reviewer và nguồn phát hành evidence cần quy trình xác minh riêng. Báo cáo hiển thị account, Region, resource và reviewer ID từ dữ liệu được đưa vào. Bộ lọc che một số mẫu khóa, credential và email. Dùng artifact đã được làm sạch trước khi nhập và duyệt lại báo cáo trước khi chia sẻ.

TASK 3B bổ sung upload S3 opt-in, bundle manifest và chính sách operator/reviewer. Xem [luồng triển khai, publish và verify](reporting-operations.md).
