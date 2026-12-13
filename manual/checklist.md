# Checklist Manual · CIS AWS Foundations Benchmark v7.1.0

Ghi account, partition, Region, tài nguyên, thời gian UTC, phạm vi đọc và người review cho mỗi kết luận. Lưu bản trích tối thiểu của evidence trong nơi được phép và che dữ liệu người dùng, log payload và địa chỉ nhận thông báo. Khi quyền đọc, phạm vi hoặc bằng chứng delivery còn thiếu, giữ mục ở trạng thái chờ xác minh.

## CIS 4.1 · CloudTrail is enabled in all regions · Manual L1

- **Mục đích** — Có lịch sử API quản trị cho mọi Region đã bật, gồm thao tác trên dịch vụ toàn cục.
- **PASS** — Có trail đa Region đang ghi, bật global service events, thu management events cả Read và Write, có độ phủ Region và evidence delivery phù hợp phạm vi đã xác minh.
- **FAIL** — Inventory đủ cho thấy thiếu trail đạt yêu cầu, đang dừng logging, phạm vi Region thiếu, selectors loại management events bắt buộc hoặc đã xác nhận log không được giao.
- **Console hoặc CLI** — Mở CloudTrail → Trails và Management events. Đối chiếu EC2 Region inventory với DescribeTrails ở mỗi Region. Dùng GetTrail, GetTrailStatus và GetEventSelectors tại Home Region.
- **Evidence** — ARN/Home Region, các Region thấy trail, trạng thái logging, global flag, selectors và thời điểm CloudTrail báo delivery. Reviewer đối chiếu mẫu S3 hoặc CloudWatch Logs với account, trail, Region và cửa sổ quan sát.
- **Khắc phục thủ công** — Sau khi được duyệt, chỉnh trail và selectors để ghi toàn bộ management Read/Write trong các Region cần có. Rà quyền delivery nếu log đến đích lỗi.
- **Xác minh lại** — Thu inventory mới, kiểm tra trạng thái và selectors tại Home Region, rồi khớp mẫu log mới với từng phần phạm vi đã cam kết.

## CIS 4.10 · AWS-managed web frontend access logging · Manual L1

- **Mục đích** — Truy vết request HTTP(S) từ dịch vụ ở biên tới log được bảo vệ.
- **PASS** — Inventory đủ để xác định frontend áp dụng. Từng frontend có ít nhất một đường ghi đủ trường request đến đích S3 hoặc CloudWatch Logs được bảo vệ. Reviewer đối chiếu mẫu request/delivery của từng frontend áp dụng.
- **FAIL** — Có frontend áp dụng thiếu access logs hoặc trường bắt buộc, đích không tồn tại, đích mở công khai, hoặc delivery đã được xác nhận không hoạt động.
- **Console hoặc CLI** — Rà CloudFront Distributions/Logging và CloudWatch Logs delivery sources, destinations, deliveries; ELB attributes/listeners; API Gateway REST/HTTP stages và access-log settings. Nếu có Classic ELB trong scope, rà listener HTTP(S) và thuộc tính AccessLog. Xác minh public endpoint, custom domain và vai trò HTTP(S) của NLB.
- **Evidence** — Danh sách frontend áp dụng và loại trừ có lý do, loại delivery, format/record fields, đích, kiểm soát truy cập thực tế và mẫu đối chiếu request đã lọc. Mẫu nên chứa thời điểm, client IP đã che, method, URI đã lọc, status, bytes và user agent đã lọc. Một inventory đầy đủ và rỗng cần ghi rõ số frontend áp dụng bằng 0.
- **Khắc phục thủ công** — Bật đường delivery phù hợp dịch vụ. Cấu hình đủ trường và quyền đích. Với NLB, xác minh điểm termination và nơi ghi được log HTTP request để đánh giá cơ chế phù hợp.
- **Xác minh lại** — Thu cấu hình mới, đối chiếu quyền đọc/ghi đích và tương quan request ID hoặc thời điểm/đường dẫn của mẫu đã duyệt với log được giao.

## CIS 5.5 · CloudTrail configuration change monitoring · Manual L1

- **Mục đích** — Phát hiện thay đổi có thể làm mất hoặc giảm độ phủ CloudTrail.
- **PASS** — Reviewer xác minh trail đa Region đang ghi management events, log group đúng, bộ lọc bao phủ CreateTrail, UpdateTrail, DeleteTrail, StartLogging và StopLogging, metric/namespace/dimensions khớp alarm, action bật, subscription đã xác nhận và thông báo có bằng chứng đến đích. Với SIEM, đối chiếu từng mắt xích tương đương.
- **FAIL** — Có bằng chứng cả đường giám sát AWS lẫn cơ chế tương đương áp dụng đều thiếu hoặc không hoạt động. Ví dụ filter bỏ sót event, alarm metric sai hoặc không có subscriber hoạt động.
- **Console hoặc CLI** — Dùng CloudTrail GetTrailStatus/GetEventSelectors, CloudWatch Logs DescribeLogGroups/DescribeMetricFilters, CloudWatch DescribeAlarms và SNS GetTopicAttributes/ListSubscriptionsByTopic. Nếu dùng SIEM, rà ingestion, rule, alert routing và biên nhận. EventBridge trigger chỉ chứng minh điều kiện gọi audit.
- **Evidence** — ARN trail và log group, pattern đã kiểm thử, metric identity, alarm action, subscription đã xác nhận và evidence một sự kiện đã được ghi nhận đi tới alert. Phân biệt SNS nhận lệnh publish với người nhận nhận được thông báo.
- **Khắc phục thủ công** — Sửa đường giao log, metric filter, alarm hoặc subscription sau phê duyệt. Nếu dùng SIEM, sửa rule tương đương và lưu evidence theo cùng scope.
- **Xác minh lại** — Đọc lại chuỗi cấu hình, thử pattern bằng event tổng hợp, rồi dùng sự kiện và bằng chứng thông báo đã được phê duyệt để xác minh delivery.
