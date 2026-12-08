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
