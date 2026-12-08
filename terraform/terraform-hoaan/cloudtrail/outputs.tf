output "trail_arn" {
  value = aws_cloudtrail.lab.arn
}

output "log_bucket" {
  value = local.log_bucket
}
