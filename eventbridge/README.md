# Trigger audit

Mỗi dịch vụ có một file rule. Một lịch chung ở daily_audit.yaml gọi Lambda lúc **15:00 giờ Việt Nam hằng ngày**. Sự kiện khớp rule gọi Lambda ngay khi EventBridge nhận được. Cả hai cùng trỏ đến AuditFunctionArn. Triển khai lịch ở một region; khi thêm stack region khác đặt DailyAuditEnabled=false để tránh gửi báo cáo hằng ngày nhiều lần.

| File | Khi nào cần đánh giá lại |
|---|---|
| rds_events.yaml | DB trong lab phát RDS DB Instance Event, gồm cả thông báo vận hành |
| s3_events.yaml | Tạo bucket, sửa policy, versioning/MFA Delete, access logging hoặc Block Public Access |
| cloudtrail_events.yaml | Thay đổi trail, trạng thái logging hoặc event selectors |
| ec2_events.yaml | EBS default encryption, security group của VPC hoặc cấu hình metadata của instance |
| cloudwatch_logs_events.yaml | Thêm, sửa, xóa metric filter |
| cloudwatch_events.yaml | Thay đổi alarm hoặc bật/tắt alarm actions |
| securityhub_events.yaml | Bật/tắt Security Hub |
| elb_events.yaml | Tạo load balancer hoặc thay đổi thuộc tính như access logging (phạm vi web front end chọn cho lab) |

Rule RDS nhận sự kiện trực tiếp từ dịch vụ. Các rule còn lại lọc các API quản trị thành công qua CloudTrail trên default bus; cần trail đang logging management write events. Rule chỉ kích hoạt kiểm tra. Lambda cần xử lý source, detail-type và tài nguyên trong event; kết luận PASS/FAIL lấy từ API dịch vụ. EventBridge chuyển nguyên event cho các rule, còn Scheduler chuyển mode=scheduled. Lịch dùng để rà soát lại cả những mục không có event, gồm mục manual. Các rule ngoài RDS áp dụng cho dịch vụ trong account/region triển khai. Chưa tạo rule IAM, Lambda hoặc lịch remediation trong stack này.

## Triển khai

Sửa file tương ứng ở đây, rồi chạy từ thư mục gốc:

~~~powershell
python scripts/sync_template.py
aws cloudformation validate-template --template-body file://template.yaml --region us-east-1
aws cloudformation deploy --stack-name cis-audit-eventbridge --template-file template.yaml --region us-east-1 --parameter-overrides AuditFunctionArn=ARN_LAMBDA SchedulerRoleArn=ARN_ROLE DbId=DB_IDENTIFIER
~~~

Thay ba giá trị mẫu bằng tài nguyên thật. Lambda phải tồn tại cùng region. Role có sẵn cần trust scheduler.amazonaws.com và quyền invoke Lambda đích; người deploy cần iam:PassRole cho role đó. Chỉ deploy một lần cho cùng bộ trigger và kiểm tra các rule lab cũ trước khi bật để tránh kích hoạt trùng. Sau deploy, kiểm tra Targets trong EventBridge và Next invocation trong Scheduler.
