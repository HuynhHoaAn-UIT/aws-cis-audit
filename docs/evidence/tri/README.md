# Evidence — Huỳnh Minh Trí

**Local only, chưa phải bằng chứng chạy AWS.**

- `local-tests.txt`: output unittest thực thi trên code của nhánh này.
- `offline-demo.txt`: structured logs và nội dung SNS được mock; không gửi SNS thật.
- `target-discovery.md`: kết quả API discovery read-only thật và đối chiếu môi trường;
  tài khoản kết nối chưa khớp tài nguyên nhóm, không phải deployment evidence.
- Không có ảnh CloudWatch Logs/email SNS thật; không tạo ảnh giả thay thế.

## Thu bằng chứng sau khi chủ môi trường deploy

1. Bật đúng các control theo `docs/tri-submission.md`, chạy
   `{"mode":"scheduled"}` tại Lambda.
2. Chụp cấu hình test event và kết quả invocation, che account/email nếu cần.
3. Chụp CloudWatch Logs cùng `request_id`: `control_result` cho cả 6 control,
   `audit_summary`, `sns_accepted` (hoặc `ses_accepted`).
4. Chụp email thực nhận với subject/time/counts trùng lần chạy.
   SNS accepted chỉ chứng minh API nhận message, chưa chứng minh email đã tới.
5. Chụp RDS public/Multi-AZ/deletion protection; monitoring filter/alarm/topic và
   confirmed subscription; Security Hub của đúng region.
6. Lưu lần chạy FAIL/ERROR và lần sau khắc phục nếu có; không cố ý làm tài nguyên
   public hoặc tắt bảo vệ chỉ để demo. MANUAL là kết quả hợp lệ cho phạm vi partial.
7. Ghi region, thời điểm, commit triển khai, Lambda version và request_id trong
   `cloud-run.md`; thêm ảnh đã che dữ liệu nhạy cảm rồi commit bổ sung.

Không commit credential, file `.env`, access token, địa chỉ email cá nhân hoặc
log chứa dữ liệu nhạy cảm. Không thay đổi cron Scheduler trong commit.
