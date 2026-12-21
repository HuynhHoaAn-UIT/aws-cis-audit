output "account_id" {
  description = "AWS Account ID hiện tại."
  value       = data.aws_caller_identity.current.account_id
}

output "lab_role_arn" {
  description = "ARN của LabRole được tái sử dụng (không tạo IAM Role mới)."
  value       = local.lab_role_arn
}

output "hardened_mode" {
  description = "Trạng thái cấu hình hiện tại (false = Vòng 1 FAIL, true = Vòng 2 Hardened)."
  value       = var.hardened
}

output "rds_identifier" {
  description = "DBInstanceIdentifier cho CIS 3.2.3 và 3.2.4."
  value       = module.rds.db_identifier
}

output "rds_publicly_accessible" {
  value = module.rds.publicly_accessible
}

output "rds_multi_az" {
  value = module.rds.multi_az
}

output "kms_key_id" {
  description = "KMS Key ID cho CIS 4.6."
  value       = module.kms.key_id
}

output "kms_key_arn" {
  description = "KMS Key ARN cho CIS 4.6."
  value       = module.kms.key_arn
}

output "kms_rotation_enabled" {
  value = module.kms.rotation_enabled
}

output "cloudtrail_arn" {
  description = "CloudTrail ARN dùng chung cho Monitoring 5.3, 5.4, 5.10."
  value       = module.monitoring.trail_arn
}

output "cloudtrail_log_group" {
  value = module.monitoring.log_group_name
}

output "monitoring_sns_topic_arn" {
  description = "SNS Topic nhận cảnh báo từ CloudWatch Alarms 5.3, 5.4, 5.10."
  value       = module.monitoring.sns_topic_arn
}

output "monitoring_alarm_names" {
  description = "Danh sách CloudWatch Alarms đã tạo (rỗng ở Vòng 1, đủ 3 alarm ở Vòng 2)."
  value       = module.monitoring.alarm_names
}

output "ec2_instance_id" {
  description = "EC2 Instance ID cho CIS 6.7 (IMDSv2)."
  value       = module.ec2.instance_id
}

output "lab_security_group_id" {
  description = "Security Group lab dùng để test CIS 6.4 và kích hoạt cảnh báo CIS 5.10."
  value       = module.rds.security_group_id
}

output "lab_vpc_id" {
  description = "VPC ID của hạ tầng lab."
  value       = module.rds.vpc_id
}

output "log_bucket_name" {
  description = "S3 Bucket lưu log CloudTrail (test CIS 3.1.1 và 3.1.4)."
  value       = module.monitoring.log_bucket_name
}
