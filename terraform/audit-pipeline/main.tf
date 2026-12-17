data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  name      = "nt542-audit-pipeline"
  account   = data.aws_caller_identity.current.account_id
  partition = data.aws_partition.current.partition
  regions   = length(var.audit_regions) == 0 ? [var.region] : sort(tolist(var.audit_regions))
  root      = "${path.module}/../.."
  audit     = "${local.root}/lambda/audit"
  sources = merge(
    { for f in fileset(local.audit, "**/*.py") : f => "${local.audit}/${f}" },
    { for f in fileset(local.root, "reporting/**/*.py") : f => "${local.root}/${f}" }
  )
}

data "archive_file" "audit" {
  type        = "zip"
  output_path = "${path.module}/audit.zip"
  dynamic "source" {
    for_each = local.sources
    content {
      filename = source.key
      content  = file(source.value)
    }
  }
}

resource "aws_sns_topic" "audit" {
  name = local.name
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.audit.arn
  protocol  = "email"
  endpoint  = var.email
}

resource "aws_cloudwatch_log_group" "audit" {
  name              = "/aws/lambda/${local.name}"
  retention_in_days = 14
}

resource "aws_lambda_function" "audit" {
  function_name    = local.name
  role             = var.lab_mode ? "arn:${local.partition}:iam::${local.account}:role/LabRole" : aws_iam_role.audit[0].arn
  runtime          = "python3.12"
  handler          = "handler.handler"
  filename         = data.archive_file.audit.output_path
  source_code_hash = data.archive_file.audit.output_base64sha256
  timeout          = 300
  memory_size      = 512

  environment {
    variables = {
      AUDIT_DISCOVERY        = "true"
      AUDIT_EXPECTED_ACCOUNT = local.account
      AUDIT_REGIONS          = join(",", local.regions)
      AUDIT_TOPIC_ARN        = aws_sns_topic.audit.arn
      AUTO_REMEDIATE_CIS_4_5 = tostring(var.enable_cis_4_5_remediation)
      REMEDIATION_TRAIL_ARN  = var.remediation_trail_arn
    }
  }

  depends_on = [aws_iam_role_policy.audit, aws_cloudwatch_log_group.audit]

  lifecycle {
    precondition {
      condition     = !(var.lab_mode && var.enable_cis_4_5_remediation)
      error_message = "Lab mode supports audit only. Disable enable_cis_4_5_remediation."
    }
  }
}

output "log_group" {
  value = aws_cloudwatch_log_group.audit.name
}

output "topic_arn" {
  value = aws_sns_topic.audit.arn
}

output "function_name" {
  value = aws_lambda_function.audit.function_name
}

output "audit_regions" {
  value = local.regions
}
