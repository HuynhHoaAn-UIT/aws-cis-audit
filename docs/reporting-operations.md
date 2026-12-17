# Vận hành báo cáo CIS · TASK 3B

Reporting Engine của nhóm dùng chung cho CLI và hai Lambda. Audit tạo một cặp HTML/JSON cho invocation có kết quả. Scoped remediation tạo một cặp cho mọi kết quả operation, kể cả `BLOCKED`, `PARTIAL` và `NOT_VERIFIED`. Các report chứa cả sáu CIS và đánh dấu rõ những control chưa được audit hoặc chưa có operation. Tùy chọn `REPORT_UPLOAD_ENABLED` mặc định tắt. Lambda lấy account, partition, Region và Run ID từ context của invocation, và lấy bucket/prefix từ cấu hình triển khai.

## Vòng đời báo cáo

1. Audit và scoped remediation chạy theo workflow hiện tại, ghi finding và kết quả vào CloudWatch Logs.
2. Khi upload được bật, Lambda render và lọc HTML/JSON từ kết quả có sẵn. S3 nhận hai tệp dữ liệu có checksum và một `manifest.json` được ghi cuối. Manifest là dấu hiệu bundle đầy đủ.
3. SNS/SES hiện có gửi thêm Run ID, phạm vi CIS, account/Region, trạng thái sinh và upload, cùng URI private khi manifest được xác nhận. AWS trả message ID được ghi `ACCEPTED`. Biên nhận đến người nhận cần kiểm tra riêng.
4. Lambda ghi `notification.json` cạnh bundle đã hoàn tất. Remediation HTML/JSON tham chiếu tệp này. Nếu receipt S3 chưa được ghi, đối chiếu CloudWatch theo request ID. Receipt là phụ trợ và có checksum S3 riêng.
5. Người vận hành ghép audit trước, audit sau và evidence remediation trong manifest đầu vào đã duyệt để xuất Final Compliance Report. CLI publish yêu cầu ít nhất một control có scope audit trước/sau trùng nhau và một mốc remediation nằm giữa hai lần audit. Các thiếu hụt của sáu control vẫn xuất hiện trong report. Kết quả sửa một tài nguyên chỉ xác nhận phạm vi tài nguyên đó.

## Cấu hình triển khai

| Thiết lập | Phạm vi | Mặc định |
|---|---|---|
| `ReportUploadEnabled` / `REPORT_UPLOAD_ENABLED` | Audit role, audit deployment script, scoped stack | `false` với cấu hình mới |
| `ReportBucket` / `REPORT_BUCKET` | Tên bucket đã duyệt trong cùng account và Region chạy Lambda | Rỗng |
| `ReportPrefix` / `REPORT_PREFIX` | Namespace riêng của dự án, khớp IAM và lifecycle | `nt542` |
| `RetentionDays` | Optional bucket stack, phạm vi các prefix báo cáo của stack | `90`, có thể chỉnh `7–3650` |

- Với bucket riêng, dùng [bucket template](../lambda/nt542-report-bucket.json) và [tham số mẫu](../examples/reporting/s3-bucket-parameters.json) khi việc tạo stack được phê duyệt. Template dùng Block Public Access, Bucket owner enforced, SSE-S3, TLS, conditional PUT và lifecycle cho bốn loại prefix. Bucket và bucket policy đều có `Retain` và `UpdateReplacePolicy: Retain`.
- Với bucket được duyệt sẵn, chủ bucket kiểm tra các bảo vệ tương đương, cùng Region và owner AWS account, lifecycle riêng và quyền đọc dữ liệu. Bucket dùng cho ZIP triển khai và bucket báo cáo là hai cấu hình riêng.
- Audit dùng cùng giá trị `ReportUploadEnabled`, `ReportBucket`, `ReportPrefix` trong [audit role template](../lambda/nt542-audit-role.yaml) và [Deploy-Nt542Audit.ps1](../scripts/Deploy-Nt542Audit.ps1). Các tham số reporting không được truyền sẽ giữ giá trị đã có. Khi upload bật, cần chỉ rõ role đã được duyệt và cấu hình bucket/prefix.
- Scoped remediation dùng [scoped template](../lambda/nt542-scoped-remediation.json), [cấu hình mẫu mặc định tắt](../examples/scoped-remediation-4-2-reporting.json) và `New-Nt542ScopedDeployment.ps1` để build ZIP và tham số offline. Đặt `ReportUploadEnabled=true` khi đã duyệt bucket/prefix. Tùy chọn reporting độc lập với execution mode và EventBridge writer.
- Tắt upload bằng `ReportUploadEnabled=false` trong biểu mẫu role/stack và môi trường Lambda. Bản ghi cũ tiếp tục theo lifecycle.

Ví dụ tham số Audit sau khi được phép triển khai. Giá trị bucket và role lấy từ phạm vi đã duyệt.

~~~powershell
.\scripts\Deploy-Nt542Audit.ps1 -Sender $ApprovedSender -RoleArn $ApprovedAuditRoleArn `
    -ReportUploadEnabled true -ReportBucket $ApprovedReportBucket -ReportPrefix nt542
~~~

Khi cập nhật, script so ARN role hiện tại với `-RoleArn` trước khi ghi code hoặc cấu hình. Với upload bật, preflight mô phỏng `s3:PutObject` cho HTML, JSON, manifest và receipt trong audit prefix, cùng hai phép thử từ chối ở remediation và compliance prefix. IAM simulator cần quyền của **người triển khai**. Nếu phép thử lỗi hoặc role lệch, nhóm IAM/Lambda cần xác nhận role chuẩn hoặc triển khai với upload tắt. Simulator đánh giá policy danh tính và có giới hạn với bucket policy, SCP và môi trường mạng. Đối chiếu bucket và quyền thực thi trong hosted verification. [IAM Policy Simulator](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html)

## Object keys và IAM

~~~text
<prefix>/{audit|remediation|compliance}/<account>/<UTC-date>/<run-id>/
<prefix>/evidence/manual/<account>/raw/<control>/<UTC-date>/<run-id>/
<prefix>/evidence/manual/<account>/decisions/<control>/<UTC-date>/<run-id>/
~~~

Mỗi prefix có bundle manifest với SHA-256, số byte và Content-Type. Tệp evidence giữ nội dung byte gốc với Content-Type `application/octet-stream`. Tên bên S3 dựa trên digest. `index.json` nối evidence ID, digest, scope và tên artifact. Reviewer decision có `decision.json` riêng. S3 PUT gửi `ExpectedBucketOwner`, `If-None-Match: *`, SSE-S3, checksum và metadata của run. Audit và scoped remediation dùng Lambda request ID. CLI yêu cầu `run_id` hợp lệ đã chọn trong manifest đầu vào.

Test `test_report_commit_is_last_and_checksums_cover_exact_bytes` minh họa manifest từ S3 mock. Report S3 và CLI offline dùng chung artifact bytes.

| Principal | `s3:PutObject` | `s3:GetObject` / `s3:ListBucket` |
|---|---|---|
| Audit Lambda, khi opt-in | `<prefix>/audit/<account>/*` | Quyền báo cáo chỉ ghi |
| Scoped remediation Lambda, khi opt-in | `<prefix>/remediation/<account>/*` | Quyền báo cáo chỉ ghi |
| Reporting operator | `<prefix>/compliance/<account>/*` | Đọc report và raw/decision dưới account của prefix được duyệt. `ListBucket` giới hạn `s3:prefix`. |
| Manual evidence uploader | `evidence/manual/<account>/raw/<control>/<date>/<run-id>/*` trong prefix đã duyệt | Quyền riêng cho ingest evidence |
| Manual reviewer | `evidence/manual/<account>/decisions/<control>/<decision-date>/<run-id>/*` trong prefix đã duyệt | Get/List chính xác raw run của control được giao. |
| Deployment principal | Quản lý stack và publish ZIP theo quyền triển khai đã duyệt | Quản lý IaC, gắn policy và truyền role cho Lambda theo phạm vi đã duyệt. |

[Policy template cho operator và reviewer](../lambda/nt542-report-operator-iam.json) tạo IAM managed policies để quản trị viên gắn riêng cho principal được duyệt. `EvidenceDate`, `DecisionDate` và `EvidenceRunId` cố định đúng hồ sơ reviewer. Các policy runtime chỉ có quyền S3 theo prefix. Quyền sửa cấu hình AWS thuộc riêng scoped writer và vẫn giới hạn control/ARN.

## Manual evidence và provenance

Chuẩn bị tệp evidence sạch, manifest đầu vào và reviewer decision theo [hợp đồng TASK 3A](reporting.md). Sau khi được phép dùng AWS, evidence uploader dùng `--kind manual-evidence` và reviewer dùng `--kind manual-review` với `--control 4.1`, `4.10` hoặc `5.5`. Hai bước dùng cùng Run ID đã duyệt và ngày tương ứng trong IAM. Để publish quyết định, CLI kiểm nội dung evidence cục bộ, SHA-256, scope và liên hệ tới bước verification. Báo cáo ghi identity là `SELF_ASSERTED`, `authenticated_approval=false` và `evidence_authenticity=NOT_VERIFIED`.

SHA-256 xác minh tính toàn vẹn theo manifest. AWS principal upload có thể được ghi nhận riêng bằng CloudTrail S3 data events theo prefix raw/decisions sau phê duyệt. Khi dùng principal cá nhân hoặc phiên federation có định danh truy vết, đối chiếu `userIdentity`, event time, key, request ID và checksum trong hồ sơ đã duyệt. Upload bằng một phiên IAM xác thực là chứng cứ về thao tác upload của phiên đó. Xác thực reviewer approval và nguồn gốc nội dung evidence vẫn cần đối chiếu danh tính được giao và quy trình phê duyệt. AWS Academy dùng role chia sẻ thì attribution cá nhân còn hạn chế. Stack này lưu decision và evidence riêng. Việc cấu hình CloudTrail data events là bước duyệt riêng. [AWS CloudTrail data events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)

Ví dụ publish Final Compliance Report sau phê duyệt AWS. Hai audit snapshot và remediation evidence lấy từ invocation hoặc hồ sơ đã kiểm tra bằng [CLI offline](reporting.md).

~~~powershell
python -B scripts/Publish-CisReports.py publish --kind compliance --input .\approved\run.json `
    --observed-at 2026-12-01T11:00:00Z --bucket $ReportBucket --prefix nt542 `
    --account $Account --region us-east-1 --profile $Profile --enable-upload
~~~

Dùng lệnh tương tự cho `manual-evidence` và `manual-review`, thêm `--control` và chọn profile có quyền cho đúng hồ sơ. Lệnh generate và verify chạy bằng thư viện chuẩn Python. [Tái tạo báo cáo tổng hợp offline](reporting.md#chạy-với-dữ-liệu-tổng-hợp)

## Tra lịch sử và tải sau khi AWS được duyệt

Các ví dụ dùng AWS CLI v2 và profile đã được cấp quyền. Đặt `$KeyRoot` theo Run ID trong notification hoặc log `report_publication`. Để xem lịch sử, dùng account prefix dưới đây và lọc các key kết thúc bằng `/manifest.json`. Với reviewer, dùng prefix từ policy của đúng raw run.

~~~powershell
$History = "nt542/audit/$Account/"  # Đổi audit thành remediation hoặc compliance
aws s3api list-objects-v2 --bucket $ReportBucket --prefix $History --expected-bucket-owner $Account `
    --query "Contents[?ends_with(Key, '/manifest.json')].Key" --profile $Profile

$Kind = 'audit'  # remediation hoặc compliance
$KeyRoot = "nt542/$Kind/$Account/$UtcDay/$RunId/"  # Hoặc key root của raw/decision
$Destination = New-Item -ItemType Directory -Path (Join-Path $PWD $RunId)
aws s3api get-object --bucket $ReportBucket --key "${KeyRoot}manifest.json" --expected-bucket-owner $Account `
    --checksum-mode ENABLED --profile $Profile (Join-Path $Destination.FullName 'manifest.json')
$Manifest = Get-Content -LiteralPath (Join-Path $Destination.FullName 'manifest.json') -Raw | ConvertFrom-Json
foreach ($Entry in $Manifest.artifacts) {
    if ($Entry.name -cnotmatch '^[a-z0-9][a-z0-9.-]{0,96}$' -or $Entry.name.Contains('..')) { throw 'Invalid artifact name' }
    aws s3api get-object --bucket $ReportBucket --key "${KeyRoot}$($Entry.name)" --expected-bucket-owner $Account `
        --checksum-mode ENABLED --profile $Profile (Join-Path $Destination.FullName $Entry.name)
    if ($LASTEXITCODE -ne 0) { throw 'Artifact download failed' }
}
python -B scripts/Publish-CisReports.py verify --manifest (Join-Path $Destination.FullName 'manifest.json')
~~~

Với artifact đã xác minh, mở HTML trong trình duyệt cục bộ và chọn **Print → Save as PDF** khi cần. Với manual evidence, dùng `index.json` để đối chiếu ID và digest. Với trạng thái gửi, tải `notification.json` bằng `get-object --checksum-mode ENABLED`, đối chiếu Run ID và manifest key. Dữ liệu nghiệp vụ và tài liệu evidence cần được lưu ở thư mục được bảo vệ theo quyền của nhóm.

## Lỗi, replay và retention

- `FAILED` khi lần ghi đầu chưa được xác nhận, `PARTIAL` khi đã xác nhận ít nhất một object và chưa xác nhận manifest. `UNCONFIRMED` có thể xảy ra nếu mạng rớt sau khi S3 đã lưu. Kiểm manifest bằng principal đọc và verify toàn bundle để biết kết quả thực.
- Trùng Run ID trả collision từ conditional PUT. Lambda có quyền ghi hạn chế nên chẳng thể tự phân biệt bundle đã đủ với bundle dở dang cùng key. Một invocation mới có request ID mới và được lưu riêng. Event replay vẫn đi qua safety gate hiện tại. Cơ chế này bảo vệ object theo key, chưa cung cấp exactly-once cho sự kiện hoặc invocation.
- Nếu cần dựng lại report, lấy kết quả từ CloudWatch theo request ID rồi dùng `Generate-CisReports.py`. Khi được cấp quyền đúng prefix cho thao tác phục hồi, `Publish-CisReports.py publish --kind audit|remediation` có thể publish với Run ID mới. Việc dựng lại chỉ dùng dữ liệu đã có.
- Trạng thái SNS/SES ở log và receipt riêng. Khi S3 hết thời gian hoặc lỗi, báo cáo ở log giữ trạng thái publish, và finding/operation vẫn theo luồng cũ. Với timeout kết thúc toàn bộ Lambda, AWS có thể retry invocation theo cấu hình nguồn. Safety gate và replay protection của scoped remediation vẫn áp dụng.
- Lifecycle mặc định hết hạn sau 90 ngày trên audit, remediation, compliance và manual evidence. Hồ sơ dở dang hết hạn theo cùng lifecycle. Với stack tùy chọn, vô hiệu upload trước khi thu hồi quyền ghi. Quản trị viên duyệt việc giữ policy TLS nếu xóa stack có bucket Retain, cùng việc dọn bucket và chính sách evidence theo quy định nhóm.

## Chi phí và giới hạn lab

Ví dụ S3 Standard tại `us-east-1` với 750 bundle/tháng, mỗi bundle 200 KiB và lưu 90 ngày tạo khoảng 0,46 GB ở trạng thái ổn định. Với giả định 4 PUT/bundle, 1.500 GET và 100 LIST/tháng, phần S3 xấp xỉ **0,027 USD/tháng** trước thuế và truyền dữ liệu. Ước tính dùng 0,023 USD/GB-tháng, 0,005 USD/1.000 PUT hoặc LIST và 0,0004 USD/1.000 GET. Lambda, CloudWatch và CloudTrail data events được tính riêng. Dung lượng evidence và tần suất export thực tế có thể thay đổi tổng chi phí. [AWS S3 Pricing](https://aws.amazon.com/s3/pricing/)

Xác minh giới hạn AWS Academy của lớp về quyền tạo/gắn IAM policy, CloudFormation, Region, thời hạn session và ngân sách. Nếu LabRole không thể cấp quyền theo prefix riêng hoặc không thể truy vết reviewer, dùng bộ báo cáo offline hoặc môi trường đã được quản trị viên duyệt. Boto3/Botocore offline là 1.43.126. ZIP dùng SDK có sẵn của Lambda theo convention nhóm. Task 3C cần kiểm version của runtime có các tham số conditional PUT và checksum. [AWS Lambda SDK runtime](https://docs.aws.amazon.com/lambda/latest/dg/lambda-python.html#python-sdk-included-runtime) · [AWS Academy Learner Lab](https://builder.aws.com/content/32E1EQtdsojEIqMZ4haf7CYLBuE/teaching-ai-agent-to-work-inside-aws-academy-learner-lab)

## TASK 3C · Final integration review

### Kết quả local

- Python 3.12 với Boto3/Botocore 1.43.126 đạt 113 test baseline và 117 test sau tinh gọn. Audit scheduled, scoped dry-run và CIS 4.5 chạy bằng ZIP thật trong tiến trình cô lập, với upload bật và tắt, dùng AWS client mock. Bộ test giữ nguyên các ca event-driven writer, rule ID, ENI, re-audit, replay, S3 và SNS/SES.
- Năm CloudFormation template qua `cfn-lint` và các script PowerShell qua parser. Sáu báo cáo tổng hợp khớp từng byte với TASK 3B. Lệnh `verify` chạy được với `python -I -S` và báo lỗi khi đổi byte artifact. S3 giữ checksum, conditional PUT, manifest ghi cuối và notification receipt riêng.
- Release candidate gồm 70 đường dẫn. Tám đầu ra sinh tự động được loại bằng `.gitignore` và giữ local. Cùng builder tạo `audit.zip` và `remediation.zip`. Schema và dữ liệu fixture vẫn trong repository để chạy lại.
- Hash tổng hợp của 13.610 tệp trong repository tham chiếu cá nhân khớp trước và sau. Toàn bộ kết quả ở đây là offline.

### Tích hợp Git cần nhóm duyệt

`origin/main` ở `b6fa398` và `origin/feat/tri-rds-monitoring-controls` ở `0add63b` sau fetch. Cả hai phần chạm vào `handler.py` (routing, target và đọc resource), `registry.py` (các nhóm control), `report.py` (tên hiển thị). Bản tích hợp tạm giữ nhóm RDS, monitoring và Security Hub của Trí cùng ba nhóm inventory, log chunks và reporting opt-in của phần này. Hai file ignore cần giữ các rule của cả hai nhánh.

Suite nguyên bản của Trí đạt 21/21. Bản tích hợp tạm ban đầu chạy 138 test và có một lỗi ở test registry do assertion cố định 9 control. Sau khi kiểm tra đúng tập 15 ID trong bản sao tạm, suite đạt 138/138. Đề xuất nhóm duyệt assertion theo tập ID và cho CI của Trí gọi `python scripts/build_lambda_zip.py --target audit --output audit.zip`, rồi import trực tiếp ZIP. Nhóm triển khai cũng cần kiểm quyền đọc `securityhub:DescribeHub` nếu bật control của Trí. Branch và CI của Trí vẫn dùng ref hiện tại.

### Hosted verification · NOT RUN

1. Phê duyệt account, Region, bucket, prefix, budget, retention và role của từng principal. Review change set của các stack và hash ZIP.
2. Sau khi được phép, kiểm chính sách TLS, ownership, block public access, conditional PUT, quyền đọc/ghi/list theo prefix và việc truy cập chéo bị từ chối. Xác nhận event-driven writer theo thiết lập đang được duyệt.
3. Chạy một scheduled audit, một scoped dry-run và một hồ sơ manual đã được duyệt. Đối chiếu request ID, manifest và SHA-256, trạng thái SNS/SES, reviewer attribution và scope của Final Compliance Report.
4. Kiểm phục hồi upload lỗi, collision, artifact thiếu và report giữ finding chưa xử lý. Mọi config-write trên tài nguyên thử cần phê duyệt riêng; kiểm bằng sổ theo dõi live và regression sau rollout.

Đối chiếu báo cáo theo benchmark version, CIS ID, account, partition, Region, resource, request ID và thời điểm quan sát. Giữ các finding còn mở, coverage gap, log thiếu mảnh và manual review trong kết quả. Fixture nằm trong `examples/reporting/`. HTML/JSON sinh ra và ZIP lưu vào `artifacts/` hoặc thư mục cục bộ khác.
