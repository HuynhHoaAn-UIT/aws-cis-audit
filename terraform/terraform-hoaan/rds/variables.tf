variable "identifier" {
  type = string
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
