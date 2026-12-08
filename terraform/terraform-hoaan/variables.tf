variable "region" {
  type    = string
  default = "us-east-1"
}

variable "lab_name" {
  type    = string
  default = "hoaan-cis"

  validation {
    condition     = can(regex("^[a-z][a-z0-9]*(-[a-z0-9]+)*$", var.lab_name)) && length(var.lab_name) <= 40
    error_message = "Use at most 40 lowercase letters, digits and single hyphens, starting with a letter."
  }
}

variable "existing_subnet_ids" {
  description = "Existing RDS subnets in the same VPC across at least two AZs."
  type        = set(string)
  default     = []

  validation {
    condition     = length(var.existing_subnet_ids) != 1
    error_message = "Provide at least two subnet IDs or leave empty to create the lab VPC."
  }
}

variable "existing_log_bucket" {
  description = "Existing dedicated lab bucket whose delivery policy this module may manage."
  type        = string
  default     = null
}
