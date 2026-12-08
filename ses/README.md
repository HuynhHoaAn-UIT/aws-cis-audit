# Email của lab CIS

Từ thư mục gốc, đăng ký hai mẫu text trong SES bằng một stack riêng:

~~~powershell
aws cloudformation deploy --region us-east-1 --stack-name cis-audit-mail --template-file ses/audit_summary.yaml
~~~

Triển khai lại code Lambda Audit và Lambda Remediation từ hai thư mục tương ứng. Cấu hình SENDER và RECIPIENT trên cả hai hàm. Đặt AUDIT_TEMPLATE=cis-audit-mail-audit trên Audit và REMEDIATION_TEMPLATE=cis-audit-mail-remediation trên Remediation. AWS cung cấp AWS_REGION trong Lambda. Giữ cấu hình DB_ID, TRAIL_ARN và KEY_ARN phù hợp với từng hàm. Cả hai execution role cần ses:SendTemplatedEmail. Xác minh địa chỉ gửi và cả địa chỉ nhận nếu SES còn trong sandbox.

Audit gửi tổng số control, trạng thái và bằng chứng. Remediation gửi khi trail thiếu khóa, cập nhật thành công và GetTrail trả về đúng ARN khóa. Nếu SES lỗi sau khi trail đã sửa, kiểm tra log Lambda; lần chạy lại sẽ bỏ qua trail đã có khóa.
