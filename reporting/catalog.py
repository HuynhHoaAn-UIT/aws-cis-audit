"""CIS metadata and reviewer instructions for the reporting contract."""

BENCHMARK = "CIS AWS Foundations Benchmark v7.1.0"
CONTROLS = {
    "4.1": ("CloudTrail enabled in all Regions", "MANUAL", "L1"),
    "4.2": ("CloudTrail log file validation", "AUTOMATED", "L2"),
    "4.10": ("Access logging for AWS-managed web frontends", "MANUAL", "L1"),
    "5.5": ("CloudTrail configuration change monitoring", "MANUAL", "L1"),
    "6.4": ("IPv6 ingress to management ports", "AUTOMATED", "L1"),
    "6.5": ("Default VPC security group restricts all traffic", "AUTOMATED", "L2"),
}

MANUAL = {
    "4.1": {
        "expected": "Trail đa Region đang ghi management Read và Write, bật global service events và có bằng chứng giao S3 cho mọi Region trong scope.",
        "safety": "Xác nhận account, Home Region, owner trail và chính sách bucket/KMS. Phối hợp với chủ organization trail và giữ đường giao log đang hoạt động trong khi thay đổi.",
        "console_steps": [
            "Đối chiếu danh sách AWS Regions đã bật và ghi rõ Region nào có, thiếu hoặc chưa xác minh được evidence.",
            "Trong CloudTrail → Trails, chọn trail đúng ARN tại Home Region. Lưu cấu hình Multi-Region, trạng thái logging, global service events và selector hiện tại làm evidence trước.",
            "Sau phê duyệt, chỉnh hoặc tạo trail đa Region theo phạm vi đã duyệt. Bắt đầu logging nếu trail phù hợp đang dừng. Trong Management events, bật Read và Write, kiểm tra các điều kiện loại trừ và lưu.",
            "Trong S3, mở bucket và prefix đúng trail. Đối chiếu object đã giao với account, từng Region và cửa sổ UTC. Đọc lại trạng thái, selector và bảng coverage từng Region để reviewer kiểm evidence sau.",
        ],
        "cli_reference": [
            "aws ec2 describe-regions --all-regions",
            "aws cloudtrail get-trail --name <trail-arn> --region <home-region>",
            "aws cloudtrail get-trail-status --name <trail-arn> --region <home-region>",
            "aws cloudtrail get-event-selectors --trail-name <trail-arn> --region <home-region>",
            "aws s3api list-objects-v2 --bucket <bucket> --prefix <approved-account-region-prefix>",
        ],
        "checklist": {
            "region_coverage": "Có kết quả riêng cho từng Region đã khai báo.",
            "trail_configuration": "Xác minh trail đa Region, global events, ARN, Home Region và trạng thái logging.",
            "management_events": "Xác minh selector bao phủ management Read và Write trong scope.",
            "s3_delivery": "Đối chiếu log object thực tế ở S3 với từng Region và cửa sổ review.",
        },
    },
    "4.10": {
        "expected": "Mỗi frontend HTTP(S) áp dụng có access logging với trường request cần thiết, destination được bảo vệ và evidence request khớp log đã giao.",
        "safety": "Chỉ kiểm dịch vụ đã triển khai. Xác nhận owner, quyền ghi của dịch vụ tới đích và quyền đọc reviewer. Che URI, IP và payload nhạy cảm. Gửi request kiểm thử chỉ sau khi được duyệt.",
        "console_steps": [
            "Kiểm kê CloudFront, ALB, NLB, Classic ELB và stage REST/HTTP API đã triển khai trong phạm vi. Ghi lại loại frontend, cấu hình trước, điểm kết thúc TLS/HTTP và phần inventory chưa kiểm được.",
            "CloudFront → Distributions → Logging. Với standard logging v2, thêm đích S3, CloudWatch Logs hoặc Firehose đã duyệt. Với legacy, xác nhận bucket, quyền ghi và prefix riêng của log S3.",
            "EC2 → Load Balancers → Attributes → Edit. Với ALB hoặc Classic ELB dùng S3, bật Access logs và chọn URI đã cấp quyền. Kiểm delivery qua Integrations nếu tài nguyên dùng CloudWatch. Với NLB, xác minh loại listener và kiểm nơi ghi HTTP request trên đường truyền thực tế vì log kết nối TLS chỉ chứng minh hoạt động ở lớp kết nối.",
            "API Gateway REST → Stages → Logs and tracing hoặc HTTP API → Monitor → Logging. Chọn stage, bật access logging, nhập ARN log group và trường request ID trong định dạng log. Với REST, xác nhận role ghi CloudWatch Logs của account.",
            "Áp dụng thay đổi đã duyệt sau khi kiểm policy và mã hóa của đích log. Gửi request thử khi được duyệt, rồi dùng request ID hoặc cửa sổ UTC để khớp record đã giao. Reviewer kiểm evidence trước và sau theo từng frontend.",
        ],
        "cli_reference": [
            "aws cloudfront list-distributions",
            "aws cloudfront get-distribution-config --id <distribution-id>",
            "aws logs describe-deliveries --region <delivery-region>",
            "aws elbv2 describe-load-balancer-attributes --load-balancer-arn <arn> --region <region>",
            "aws elb describe-load-balancer-attributes --load-balancer-name <name> --region <region>",
            "aws apigateway get-stages --rest-api-id <api-id> --region <region>",
            "aws apigatewayv2 get-stages --api-id <api-id> --region <region>",
        ],
        "checklist": {
            "frontend_inventory": "Đối chiếu đầy đủ frontend đang triển khai và những mục loại trừ.",
            "access_logging": "Xác minh loại log và trường request bắt buộc trên từng frontend.",
            "destination_protection": "Xác minh đích, quyền giao log và quyền truy cập hiệu lực.",
            "request_correlation": "Đối chiếu request đã duyệt với access log thực tế cho từng frontend áp dụng.",
        },
    },
    "5.5": {
        "expected": "Thông báo end-to-end khi cấu hình CloudTrail đổi, qua CloudWatch Logs và SNS hoặc cơ chế tương đương đã được reviewer xác minh.",
        "safety": "Xác nhận trail, log group, metric namespace, topic và người nhận. Dùng mẫu tổng hợp kiểm pattern. Thử delivery bằng event đã được phê duyệt hoặc bằng chứng lịch sử phù hợp.",
        "console_steps": [
            "Trong CloudTrail, xác minh trail đang ghi management events và có delivery tới CloudWatch Logs hoặc đầu vào SIEM được duyệt. Nếu thiếu, cấu hình lại đầu vào và quyền ghi theo phê duyệt.",
            "Trong CloudWatch Logs → Log groups → Metric filters, tạo hoặc sửa filter để bao phủ CreateTrail, UpdateTrail, DeleteTrail, StartLogging và StopLogging từ CloudTrail. Kiểm pattern với fixture đủ năm event, rồi xác nhận namespace và metric.",
            "Trong CloudWatch → Alarms, chọn đúng metric name, namespace và dimensions. Kiểm điều kiện, bật alarm actions và cấu hình destination đã duyệt. Nếu dùng SNS, mở topic và xác minh subscription confirmed.",
            "Đối chiếu chuỗi event → log → metric → alarm → biên nhận thông báo hoặc chuỗi SIEM tương đương. Dùng event đã được duyệt hoặc evidence thực tế trước đó. Reviewer kiểm delivery và ghi mắt xích còn thiếu.",
        ],
        "cli_reference": [
            "aws cloudtrail get-trail-status --name <trail-arn> --region <home-region>",
            "aws logs describe-metric-filters --log-group-name <log-group> --region <region>",
            "aws cloudwatch describe-alarms --alarm-names <alarm-name> --region <region>",
            "aws sns list-subscriptions-by-topic --topic-arn <topic-arn> --region <region>",
        ],
        "checklist": {
            "trail_delivery": "Xác minh event CloudTrail đến log group hoặc SIEM.",
            "metric_filter": "Xác minh pattern bao phủ đúng năm API thay đổi CloudTrail.",
            "alarm": "Xác minh metric identity, điều kiện alarm và action.",
            "notification_destination": "Xác minh destination và subscription confirmed nếu dùng SNS.",
            "notification_delivery": "Liên kết event hợp lệ với bằng chứng thông báo đến đích.",
        },
    },
}
