output "trail_arn" {
  value = aws_cloudtrail.lab.arn
}

output "log_bucket" {
  value = aws_s3_bucket.logs.id
}
