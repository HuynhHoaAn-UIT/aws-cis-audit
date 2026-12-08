variable "trail_name" {
  type = string
}

variable "existing_log_bucket" {
  description = "Existing dedicated lab bucket whose delivery policy this module may manage."
  type        = string
  default     = null
}
