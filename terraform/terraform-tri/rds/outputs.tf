output "db_identifier" {
  value = aws_db_instance.lab.identifier
}

output "db_arn" {
  value = aws_db_instance.lab.arn
}

output "publicly_accessible" {
  value = aws_db_instance.lab.publicly_accessible
}

output "multi_az" {
  value = aws_db_instance.lab.multi_az
}

output "vpc_id" {
  value = local.vpc_id
}

output "primary_subnet_id" {
  value = local.create_network ? aws_subnet.db[0].id : sort(tolist(var.existing_subnet_ids))[0]
}

output "security_group_id" {
  value = aws_security_group.db.id
}
