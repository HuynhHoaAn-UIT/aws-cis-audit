output "key_id" {
  value = aws_kms_key.tri.key_id
}

output "key_arn" {
  value = aws_kms_key.tri.arn
}

output "alias_name" {
  value = aws_kms_alias.tri.name
}

output "rotation_enabled" {
  value = aws_kms_key.tri.enable_key_rotation
}
