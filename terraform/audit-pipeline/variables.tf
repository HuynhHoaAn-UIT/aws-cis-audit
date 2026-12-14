variable "email" {
  description = "Email nhận báo cáo. Mở email từ AWS và xác nhận đăng ký SNS ngay lần đầu."
  type        = string
  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.email))
    error_message = "Vui lòng nhập một địa chỉ email hợp lệ."
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "audit_regions" {
  description = "Danh sách Region cần quét. Để trống để quét Region triển khai."
  type        = set(string)
  default     = []
  validation {
    condition     = alltrue([for r in var.audit_regions : can(regex("^[a-z]{2}(-[a-z0-9]+)+-[0-9]+$", r))])
    error_message = "Region không hợp lệ."
  }
}

variable "mode" {
  description = "demo chạy một lần, daily chạy theo eventbridge/daily_audit.yaml."
  type        = string
  default     = "demo"
  validation {
    condition     = contains(["demo", "daily"], var.mode)
    error_message = "Chọn demo hoặc daily."
  }
}

variable "delay_minutes" {
  type    = number
  default = 3
  validation {
    condition     = var.delay_minutes >= 2 && var.delay_minutes <= 1440 && floor(var.delay_minutes) == var.delay_minutes
    error_message = "Chọn từ 2 đến 1440 phút nguyên."
  }
}

variable "enable_cis_4_5_remediation" {
  description = "Explicit opt-in to automatically fix CIS 4.5 on ONE approved CloudTrail trail."
  type        = bool
  default     = false
}

variable "remediation_trail_arn" {
  description = "Exact approved regional CloudTrail ARN (required when auto-remediation is enabled)."
  type        = string
  default     = ""
}

variable "remediation_kms_key_arn" {
  description = "ARN of an existing enabled customer-managed KMS key approved for CloudTrail."
  type        = string
  default     = ""
}

variable "lab_mode" {
  description = "Use the existing LabRole and an EventBridge scheduled rule instead of creating IAM roles and Scheduler resources."
  type        = bool
  default     = false
}
