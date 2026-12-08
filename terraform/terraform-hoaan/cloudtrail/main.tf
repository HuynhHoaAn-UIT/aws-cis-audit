data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

locals {
  log_bucket = var.existing_log_bucket != null ? var.existing_log_bucket : aws_s3_bucket.logs[0].id
  bucket_arn = "arn:${data.aws_partition.current.partition}:s3:::${local.log_bucket}"
  account_id = data.aws_caller_identity.current.account_id
  trail_arn  = "arn:${data.aws_partition.current.partition}:cloudtrail:${data.aws_region.current.name}:${local.account_id}:trail/${var.trail_name}"
}

resource "aws_s3_bucket" "logs" {
  count         = var.existing_log_bucket == null ? 1 : 0
  bucket_prefix = "hoaan-cis-logs-"
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = local.log_bucket
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = local.log_bucket
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_policy" "delivery" {
  bucket = local.log_bucket
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "CloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = local.bucket_arn
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        Sid       = "CloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${local.bucket_arn}/AWSLogs/${local.account_id}/*"
        Condition = {
          StringEquals = {
            "aws:SourceArn" = local.trail_arn
            "s3:x-amz-acl"  = "bucket-owner-full-control"
          }
        }
      }
    ]
  })
  depends_on = [aws_s3_bucket_public_access_block.logs]
}

resource "aws_cloudtrail" "lab" {
  name                          = var.trail_name
  s3_bucket_name                = local.log_bucket
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_logging                = true
  enable_log_file_validation    = true

  # CIS 4.5 FAIL trong lab: bỏ trống kms_key_id để audit phát hiện.
  depends_on = [aws_s3_bucket_policy.delivery, aws_s3_bucket_server_side_encryption_configuration.logs]
}
