# Optional Audit FAIL -> EventBridge -> dedicated CIS 4.5 remediation Lambda.
# Only the explicitly allowlisted CloudTrail may be modified.
resource "aws_cloudwatch_log_group" "remediation" {
  count             = var.enable_cis_4_5_remediation ? 1 : 0
  name              = "/aws/lambda/${local.name}-cis-4-5-remediation"
  retention_in_days = 14
}

resource "aws_iam_role" "remediation" {
  count = var.enable_cis_4_5_remediation ? 1 : 0
  name  = "${local.name}-remediation-${var.region}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "remediation" {
  count = var.enable_cis_4_5_remediation ? 1 : 0
  role  = aws_iam_role.remediation[0].id
  name  = "single-trail-kms-remediation"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.remediation[0].arn}:*"
      },
      {
        Effect   = "Allow"
        Action   = ["cloudtrail:GetTrail", "cloudtrail:UpdateTrail"]
        Resource = var.remediation_trail_arn
      },
      {
        Effect   = "Allow"
        Action   = "kms:DescribeKey"
        Resource = var.remediation_kms_key_arn
      },
      {
        Effect   = "Allow"
        Action   = "sns:Publish"
        Resource = aws_sns_topic.audit.arn
      }
    ]
  })
}

locals {
  remediation_source = "${path.module}/../../lambda/remediation"
}

data "archive_file" "remediation" {
  count       = var.enable_cis_4_5_remediation ? 1 : 0
  type        = "zip"
  output_path = "${path.module}/remediation.zip"
  dynamic "source" {
    for_each = fileset(local.remediation_source, "**/*.py")
    content {
      filename = source.key
      content  = file("${local.remediation_source}/${source.key}")
    }
  }
}

resource "aws_lambda_function" "remediation" {
  count            = var.enable_cis_4_5_remediation ? 1 : 0
  function_name    = "${local.name}-cis-4-5-remediation"
  role             = aws_iam_role.remediation[0].arn
  runtime          = "python3.12"
  handler          = "handler.handler"
  filename         = data.archive_file.remediation[0].output_path
  source_code_hash = data.archive_file.remediation[0].output_base64sha256
  timeout          = 90
  memory_size      = 256
  environment {
    variables = {
      AUTO_REMEDIATE_CIS_4_5 = "true"
      TRAIL_ARN              = var.remediation_trail_arn
      KEY_ARN                = var.remediation_kms_key_arn
      REMEDIATION_TOPIC_ARN  = aws_sns_topic.audit.arn
    }
  }
  depends_on = [aws_iam_role_policy.remediation]
  lifecycle {
    precondition {
      condition = (
        can(regex("^arn:aws[a-z-]*:cloudtrail:${var.region}:${local.account}:trail/[A-Za-z0-9_.-]+$", var.remediation_trail_arn)) &&
        can(regex("^arn:aws[a-z-]*:kms:${var.region}:${local.account}:key/[A-Za-z0-9-]+$", var.remediation_kms_key_arn))
      )
      error_message = "Provide exact same-account, same-region CloudTrail and customer-managed KMS key ARNs."
    }
  }
}

resource "aws_cloudwatch_event_rule" "cis_fail" {
  count       = var.enable_cis_4_5_remediation ? 1 : 0
  name        = "${local.name}-cis-4-5-fail"
  description = "Approved audit CIS 4.5 FAIL routed to single-trail remediation"
  event_pattern = jsonencode({
    source        = ["custom.cis.audit"]
    "detail-type" = ["CIS Control Failed"]
    detail = {
      control_id   = ["4.5"]
      finding      = ["KmsKeyId is empty"]
      resource_arn = [var.remediation_trail_arn]
    }
  })
}

resource "aws_cloudwatch_event_target" "remediation" {
  count = var.enable_cis_4_5_remediation ? 1 : 0
  rule  = aws_cloudwatch_event_rule.cis_fail[0].name
  arn   = aws_lambda_function.remediation[0].arn
}

resource "aws_lambda_permission" "eventbridge_remediation" {
  count         = var.enable_cis_4_5_remediation ? 1 : 0
  statement_id  = "AllowApprovedCisFinding"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediation[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.cis_fail[0].arn
}

output "remediation_function_name" {
  value = var.enable_cis_4_5_remediation ? aws_lambda_function.remediation[0].function_name : null
}
