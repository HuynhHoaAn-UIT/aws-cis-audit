data "aws_availability_zones" "available" {
  state = "available"
  filter {
    name   = "zone-type"
    values = ["availability-zone"]
  }
}

resource "aws_vpc" "lab" {
  cidr_block = "10.84.0.0/24"
  tags       = { Name = var.identifier }
}

resource "aws_subnet" "db" {
  count             = 2
  vpc_id            = aws_vpc.lab.id
  cidr_block        = cidrsubnet(aws_vpc.lab.cidr_block, 2, count.index)
  availability_zone = sort(data.aws_availability_zones.available.names)[count.index]
}

resource "aws_db_subnet_group" "lab" {
  name       = var.identifier
  subnet_ids = aws_subnet.db[*].id
}

resource "aws_security_group" "db" {
  name        = var.identifier
  description = "Isolated audit lab database"
  vpc_id      = aws_vpc.lab.id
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
