locals {
  create_network = length(var.existing_subnet_ids) == 0
  vpc_id         = local.create_network ? aws_vpc.lab[0].id : data.aws_subnet.existing[sort(tolist(var.existing_subnet_ids))[0]].vpc_id
}

data "aws_subnet" "existing" {
  for_each = var.existing_subnet_ids
  id       = each.value
}

data "aws_availability_zones" "available" {
  count = local.create_network ? 1 : 0
  state = "available"
  filter {
    name   = "zone-type"
    values = ["availability-zone"]
  }
}

resource "aws_vpc" "lab" {
  count      = local.create_network ? 1 : 0
  cidr_block = "10.84.0.0/24"
  tags       = { Name = var.identifier }
}

resource "aws_subnet" "db" {
  count             = local.create_network ? 2 : 0
  vpc_id            = local.vpc_id
  cidr_block        = cidrsubnet(aws_vpc.lab[0].cidr_block, 2, count.index)
  availability_zone = sort(data.aws_availability_zones.available[0].names)[count.index]
}

resource "aws_db_subnet_group" "lab" {
  name       = var.identifier
  subnet_ids = local.create_network ? toset(aws_subnet.db[*].id) : var.existing_subnet_ids

  lifecycle {
    precondition {
      condition     = local.create_network || (length(toset([for s in data.aws_subnet.existing : s.vpc_id])) == 1 && length(toset([for s in data.aws_subnet.existing : s.availability_zone])) >= 2)
      error_message = "Select subnets in one VPC and at least two availability zones."
    }
  }
}

resource "aws_security_group" "db" {
  name        = var.identifier
  description = "Isolated audit lab database"
  vpc_id      = local.vpc_id
}

resource "aws_db_instance" "lab" {
  identifier                  = var.identifier
  engine                      = "mysql"
  instance_class              = "db.t3.micro"
  allocated_storage           = 20
  storage_type                = "gp3"
  username                    = "labadmin"
  manage_master_user_password = true
  db_subnet_group_name        = aws_db_subnet_group.lab.name
  vpc_security_group_ids      = [aws_security_group.db.id]
  publicly_accessible         = false
  skip_final_snapshot         = true

  storage_encrypted          = true # CIS 3.2.1
  auto_minor_version_upgrade = true # CIS 3.2.2
}
