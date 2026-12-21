# CIS 5.3, 5.4, 5.10: CloudTrail -> CloudWatch Logs -> Metric Filters -> CloudWatch Alarms -> SNS
# Vòng 1 (hardened=false): chỉ tạo CloudTrail + Log Group + SNS Topic (chưa có Metric Filter & Alarm -> Audit báo FAIL).
# Vòng 2 (hardened=true):  tạo đủ 3 Metric Filter + 3 Alarm đúng chuẩn CIS v7.0.0 nối về SNS Topic đã xác nhận email.

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.name
  partition  = data.aws_partition.current.partition
  trail_name = "${var.lab_name}-trail"
  trail_arn  = "arn:${local.partition}:cloudtrail:${local.region}:${local.account_id}:trail/${local.trail_name}"
  log_bucket = var.existing_log_bucket != null ? var.existing_log_bucket : aws_s3_bucket.trail_logs[0].id
  bucket_arn = "arn:${local.partition}:s3:::${local.log_bucket}"

  # Các filter pattern khớp chính xác với CIS AWS Foundations Benchmark v7.0.0 và monitoring_pipeline.py
  monitoring_controls = {
    "5.3" = {
      slug        = "root-account-usage"
      metric_name = "CISRootAccountUsageCount"
      alarm_desc  = "CIS 5.3 - Monitor usage of the AWS root account"
      pattern     = "{$.userIdentity.type=\"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType !=\"AwsServiceEvent\"}"
    }
    "5.4" = {
      slug        = "iam-policy-changes"
      metric_name = "CISIAMPolicyChangesCount"
      alarm_desc  = "CIS 5.4 - Monitor IAM policy changes"
      pattern     = "{($.eventSource=iam.amazonaws.com) && (($.eventName=DeleteGroupPolicy) || ($.eventName=DeleteRolePolicy) || ($.eventName=DeleteUserPolicy) || ($.eventName=PutGroupPolicy) || ($.eventName=PutRolePolicy) || ($.eventName=PutUserPolicy) || ($.eventName=CreatePolicy) || ($.eventName=DeletePolicy) || ($.eventName=CreatePolicyVersion) || ($.eventName=DeletePolicyVersion) || ($.eventName=AttachRolePolicy) || ($.eventName=DetachRolePolicy) || ($.eventName=AttachUserPolicy) || ($.eventName=DetachUserPolicy) || ($.eventName=AttachGroupPolicy) || ($.eventName=DetachGroupPolicy))}"
    }
    "5.10" = {
      slug        = "security-group-changes"
      metric_name = "CISSecurityGroupChangesCount"
      alarm_desc  = "CIS 5.10 - Monitor EC2/VPC security group changes"
      pattern     = "{($.eventName=AuthorizeSecurityGroupIngress) || ($.eventName=AuthorizeSecurityGroupEgress) || ($.eventName=RevokeSecurityGroupIngress) || ($.eventName=RevokeSecurityGroupEgress) || ($.eventName=CreateSecurityGroup) || ($.eventName=DeleteSecurityGroup) || ($.eventName=ModifySecurityGroupRules)}"
    }
  }
}

resource "aws_s3_bucket" "trail_logs" {
  count         = var.existing_log_bucket == null ? 1 : 0
  bucket_prefix = "${var.lab_name}-logs-"
  force_destroy = true
  tags          = merge(var.tags, { Name = "${var.lab_name}-logs" })
}

resource "aws_s3_bucket_public_access_block" "trail_logs" {
  bucket                  = local.log_bucket
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "trail_logs" {
  bucket = local.log_bucket
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_policy" "trail_logs" {
  bucket = local.log_bucket
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [local.bucket_arn, "${local.bucket_arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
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
  depends_on = [aws_s3_bucket_public_access_block.trail_logs]
}

resource "aws_cloudwatch_log_group" "trail" {
  name              = "/aws/cloudtrail/${var.lab_name}"
  retention_in_days = 14
  tags              = var.tags
}

resource "aws_cloudtrail" "tri" {
  name                          = local.trail_name
  s3_bucket_name                = local.log_bucket
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_logging                = true
  enable_log_file_validation    = true

  cloud_watch_logs_group_arn = var.attach_cloudtrail_logs ? "${aws_cloudwatch_log_group.trail.arn}:*" : null
  cloud_watch_logs_role_arn  = var.attach_cloudtrail_logs ? var.cloudtrail_logs_role_arn : null

  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }

  tags       = merge(var.tags, { Controls = "CIS-5.3 CIS-5.4 CIS-5.10" })
  depends_on = [aws_s3_bucket_policy.trail_logs, aws_s3_bucket_server_side_encryption_configuration.trail_logs]
}

resource "aws_sns_topic" "alerts" {
  name = "${var.lab_name}-monitoring-alerts"
  tags = var.tags
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.email
}

resource "aws_cloudwatch_log_metric_filter" "cis" {
  for_each       = var.hardened ? local.monitoring_controls : {}
  name           = "${var.lab_name}-${each.value.slug}"
  log_group_name = aws_cloudwatch_log_group.trail.name
  pattern        = each.value.pattern

  metric_transformation {
    name      = each.value.metric_name
    namespace = "CISBenchmark"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "cis" {
  for_each            = var.hardened ? local.monitoring_controls : {}
  alarm_name          = "${var.lab_name}-${each.value.slug}-alarm"
  alarm_description   = each.value.alarm_desc
  namespace           = "CISBenchmark"
  metric_name         = each.value.metric_name
  statistic           = "Sum"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  threshold           = 1
  evaluation_periods  = 1
  datapoints_to_alarm = 1
  period              = 300
  treat_missing_data  = "notBreaching"
  actions_enabled     = true
  alarm_actions       = [aws_sns_topic.alerts.arn]
  tags                = merge(var.tags, { Control = "CIS-${each.key}" })

  depends_on = [aws_cloudwatch_log_metric_filter.cis]
}
