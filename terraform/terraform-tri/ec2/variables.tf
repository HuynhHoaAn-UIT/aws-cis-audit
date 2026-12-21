variable "lab_name" {
  type = string
}

variable "vpc_id" {
  type = string
}

variable "subnet_id" {
  type = string
}

variable "hardened" {
  type    = bool
  default = true
}

variable "tags" {
  type    = map(string)
  default = {}
}
