variable "region" {
  description = "AWS Region triển khai hạ tầng kiểm thử (AWS Academy Learner Lab mặc định dùng us-east-1)."
  type        = string
  default     = "us-east-1"
}

variable "lab_name" {
  description = "Tiền tố đặt tên cho các tài nguyên lab của Huỳnh Minh Trí."
  type        = string
  default     = "nt542-tri-cis"
}

variable "email" {
  description = "Email nhận cảnh báo SNS cho các control Monitoring (5.3, 5.4, 5.10). Mở email xác nhận sau khi apply."
  type        = string
  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.email))
    error_message = "Vui lòng nhập địa chỉ email hợp lệ."
  }
}

variable "hardened" {
  description = "false = cố ý tạo cấu hình FAIL (Vòng 1); true = bật cấu hình khắc phục cho cả 6 control (Vòng 2)."
  type        = bool
  default     = false
}

variable "lab_role_name" {
  description = "Tên IAM Role có sẵn trên AWS Academy Learner Lab (mặc định LabRole, không tạo IAM Role mới)."
  type        = string
  default     = "LabRole"
}

variable "existing_subnet_ids" {
  description = "Để trống để Terraform tự tạo VPC + 2 subnet ở 2 AZ. Hoặc truyền tối thiểu 2 subnet thuộc 1 VPC."
  type        = set(string)
  default     = []
}

variable "attach_cloudtrail_logs" {
  description = "Gắn CloudWatch Logs vào CloudTrail bằng LabRole có sẵn để kiểm thử 5.3, 5.4, 5.10."
  type        = bool
  default     = true
}

variable "existing_log_bucket" {
  description = "Tên S3 bucket đã tạo sẵn cho CloudTrail (dùng trên Learner Lab khi SCP chặn s3:GetBucketObjectLockConfiguration)."
  type        = string
  default     = null
}
