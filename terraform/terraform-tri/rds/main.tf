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
  count                = local.create_network ? 1 : 0
  cidr_block           = "10.85.0.0/24"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = merge(var.tags, { Name = "${var.identifier}-vpc" })
}

resource "aws_internet_gateway" "lab" {
  count  = local.create_network ? 1 : 0
  vpc_id = aws_vpc.lab[0].id
  tags   = merge(var.tags, { Name = "${var.identifier}-igw" })
}

resource "aws_subnet" "db" {
  count             = local.create_network ? 2 : 0
  vpc_id            = local.vpc_id
  cidr_block        = cidrsubnet(aws_vpc.lab[0].cidr_block, 2, count.index)
  availability_zone = sort(data.aws_availability_zones.available[0].names)[count.index]
  tags              = merge(var.tags, { Name = "${var.identifier}-subnet-${count.index + 1}" })
}

resource "aws_route_table" "lab" {
  count  = local.create_network ? 1 : 0
  vpc_id = aws_vpc.lab[0].id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab[0].id
  }
  tags = merge(var.tags, { Name = "${var.identifier}-rt" })
}

resource "aws_route_table_association" "db" {
  count          = local.create_network ? 2 : 0
  subnet_id      = aws_subnet.db[count.index].id
  route_table_id = aws_route_table.lab[0].id
}

resource "aws_db_subnet_group" "lab" {
  name       = var.identifier
  subnet_ids = local.create_network ? toset(aws_subnet.db[*].id) : var.existing_subnet_ids
  tags       = var.tags

  lifecycle {
    precondition {
      condition     = local.create_network || (length(toset([for s in data.aws_subnet.existing : s.vpc_id])) == 1 && length(toset([for s in data.aws_subnet.existing : s.availability_zone])) >= 2)
      error_message = "Select subnets in one VPC and at least two availability zones."
    }
  }
}

resource "aws_security_group" "db" {
  name        = "${var.identifier}-sg"
  description = "Isolated RDS security group for CIS 3.2.3 and 3.2.4 lab (no inbound rules)"
  vpc_id      = local.vpc_id
  tags        = merge(var.tags, { Name = "${var.identifier}-sg" })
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
  skip_final_snapshot         = true
  apply_immediately           = true

  storage_encrypted          = true # Giữ sạch CIS 3.2.1
  auto_minor_version_upgrade = true # Giữ sạch CIS 3.2.2

  # CIS 3.2.3: Vòng 1 (hardened=false) cố ý public=true (FAIL); Vòng 2 (hardened=true) đổi sang false.
  publicly_accessible = !var.hardened

  # CIS 3.2.4: Vòng 1 (hardened=false) cố ý multi_az=false (FAIL); Vòng 2 (hardened=true) bật Multi-AZ.
  multi_az = var.hardened

  tags = merge(var.tags, { Controls = "CIS-3.2.3 CIS-3.2.4" })
}
