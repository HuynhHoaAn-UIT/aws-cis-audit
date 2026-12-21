variable "lab_name" {
  type = string
}

variable "hardened" {
  type    = bool
  default = false
}

variable "tags" {
  type    = map(string)
  default = {}
}
