variable "identifier" {
  type = string
}

variable "existing_subnet_ids" {
  type    = set(string)
  default = []
}

variable "hardened" {
  type    = bool
  default = false
}

variable "tags" {
  type    = map(string)
  default = {}
}
