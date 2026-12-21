variable "lab_name" {
  type = string
}

variable "email" {
  type = string
}

variable "hardened" {
  type    = bool
  default = false
}

variable "existing_log_bucket" {
  type    = string
  default = null
}

variable "attach_cloudtrail_logs" {
  type    = bool
  default = true
}

variable "cloudtrail_logs_role_arn" {
  type = string
}

variable "tags" {
  type    = map(string)
  default = {}
}
