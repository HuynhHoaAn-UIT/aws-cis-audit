# CIS 6.7: Ensure that the EC2 Metadata Service only allows IMDSv2 (Automated)
# Dựng 1 EC2 t3.micro tối giản trong VPC lab (không mở inbound) để kiểm thử & auto-remediate 6.7.

data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2023*-x86_64"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

resource "aws_security_group" "ec2" {
  name        = "${var.lab_name}-ec2-sg"
  description = "Isolated EC2 security group for CIS 6.7 lab (no inbound rules)"
  vpc_id      = var.vpc_id
  tags        = merge(var.tags, { Name = "${var.lab_name}-ec2-sg" })
}

resource "aws_instance" "lab" {
  ami                         = data.aws_ami.al2023.id
  instance_type               = "t3.micro"
  subnet_id                   = var.subnet_id
  vpc_security_group_ids      = [aws_security_group.ec2.id]
  associate_public_ip_address = false

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = var.hardened ? "required" : "optional"
  }

  root_block_device {
    encrypted   = true
    volume_type = "gp3"
  }

  tags = merge(var.tags, {
    Name    = "${var.lab_name}-ec2"
    Control = "CIS-6.7"
  })
}
