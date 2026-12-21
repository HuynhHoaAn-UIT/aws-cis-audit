variable "lab_name" {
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
