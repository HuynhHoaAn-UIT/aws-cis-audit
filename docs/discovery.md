# Tự tìm tài nguyên cho Lambda audit

EventBridge Scheduler gửi `{"mode":"scheduled"}` đến `handler.handler`. Lambda xác minh tài khoản qua STS, lấy các Region đang bật và gọi API đọc cấu hình. Tài nguyên đã có từ trước lúc triển khai cũng được kiểm tra. Không cần cung cấp tên DB hay ARN trail cho lượt quét này.

| Phạm vi | Control | Điều kiện để đánh giá |
| --- | --- | --- |
| RDS | 3.2.1–3.2.4, RDS-EXTRA-01 | Từng DB instance, phân trang và phân biệt theo Region |
| CloudTrail | 4.1, 4.2, 4.5, 5.5 | Có trail đọc được tại Home Region. Kiểm tra KMS theo từng trail và đánh giá các control tổng hợp theo tài khoản |
| CloudWatch Logs | 5.3, 5.4 | Có log group của trail đa Region đang ghi global events và đọc được danh sách metric filter |
| Security Hub | 5.16 | Đọc được HubArn tại Region đó |
| Security Group | 6.4, 6.5 | Có security group, riêng 6.5 cần nhóm mặc định |
| Frontend | 4.10 | Có frontend thuộc phạm vi của bộ thu thập CloudFront, Elastic Load Balancing hoặc API Gateway |

## Cấu hình

- Script `scripts/Deploy-Nt542Audit.ps1` đặt `AUDIT_DISCOVERY=true`. Khi cập nhật Lambda bằng ZIP riêng, đặt biến này để chuyển cấu hình cũ sang discovery. Lambda mới không có DB_ID, TRAIL_ARN và ENABLED_CONTROLS tự bật discovery. Dùng `-AuditDiscovery false` để quay về cách chạy cũ.
- Discovery mặc định xét toàn bộ registry. Chỉ đặt `AUDIT_DISCOVERY_CONTROLS` nếu cần giới hạn, ví dụ `3.2.1,4.5`. DB_ID, TRAIL_ARN và ENABLED_CONTROLS vẫn dành cho luồng cũ và sự kiện riêng lẻ.
- `AUDIT_EXPECTED_ACCOUNT` giới hạn tài khoản. `AUDIT_REGIONS` trống sẽ xét các Region đang bật. Khi demo tại một Region, có thể đặt `AUDIT_REGIONS=us-east-1`. CloudFront là dịch vụ toàn cầu.
- Đồng bộ quyền đọc trong `lambda/nt542-audit-role.yaml` với phạm vi quét. Tham số `AuditReadRegions` mặc định chỉ có us-east-1. Kiểm tra thời gian chạy và tăng `-TimeoutSeconds` khi quét nhiều Region. Khi thời gian còn lại dưới 9 giây, bộ thu thập ngừng bắt đầu các lệnh đọc mới.
- Gán ARN của cùng một SNS topic chuẩn cho tham số IAM `AuditTopicArn` và biến Lambda `AUDIT_TOPIC_ARN` (script dùng `-TopicArn`). Xác nhận email subscription. Nếu dùng role có sẵn, kiểm tra quyền Publish vào topic đó. Khi không cấu hình topic, đường gửi SES cũ vẫn yêu cầu SENDER và RECIPIENT.

## Đọc kết quả

Mỗi lượt có kết quả gửi một bản tổng hợp PASS, FAIL và MANUAL, kèm request ID. Ví dụ hai DB đầy đủ bằng chứng tạo 10 lượt kiểm tra thuộc 5 control RDS. Security group mặc định của VPC cũng là tài nguyên thật nên có thể xuất hiện dù bạn chỉ vừa tạo DB.

CloudWatch Logs ghi `discovery_started`, `control_result`, `audit_summary` và `sns_accepted` khi SNS nhận bản tin. Xem `discovery_gap` nếu thiếu quyền, thiếu bằng chứng hoặc hết thời gian. Khi có kết quả một phần, email có cảnh báo và bỏ các dòng ERROR. Khi chỉ có lỗi hoặc không có tài nguyên, xem `notification_skipped`. Không có email không chứng minh tài khoản đạt CIS. Chính sách lọc này cũng bỏ qua trường hợp dịch vụ bắt buộc chưa được bật.

Phạm vi là các dịch vụ có bộ thu thập và control trong repo. Khi thêm nhóm dịch vụ mới, đăng ký control và bổ sung bộ thu thập ở lớp `Discovery` trong `lambda/audit/handler.py`. Báo cáo S3 tùy chọn vẫn dùng phạm vi sáu control hiện có.
