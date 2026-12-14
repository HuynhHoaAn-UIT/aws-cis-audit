locals {
  # Terraform supplies the two ARN references from the CloudFormation fragment.
  daily = yamldecode(replace(file("${local.root}/eventbridge/daily_audit.yaml"), "!Ref ", "")).DailyAudit.Properties
  demo  = var.mode == "demo"
}

resource "aws_scheduler_schedule_group" "audit" {
  count = var.lab_mode ? 0 : 1
  name  = local.name
}

resource "aws_iam_role" "scheduler" {
  count = var.lab_mode ? 0 : 1
  name  = "${local.name}-scheduler-${var.region}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "scheduler.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "aws:SourceAccount" = local.account }
        ArnEquals    = { "aws:SourceArn" = aws_scheduler_schedule_group.audit[0].arn }
      }
    }]
  })
}

resource "aws_iam_role_policy" "invoke" {
  count = var.lab_mode ? 0 : 1
  role  = aws_iam_role.scheduler[0].id
  name  = "invoke-audit-only"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "lambda:InvokeFunction"
      Resource = aws_lambda_function.audit.arn
    }]
  })
}

# Keep the scheduled instant stable across plans. Replacing the clock replays the demo.
resource "time_static" "demo" {
  count = local.demo ? 1 : 0
  triggers = {
    delay = tostring(var.delay_minutes)
    email = var.email
  }
  depends_on = [aws_iam_role_policy.invoke, aws_sns_topic_subscription.email, aws_lambda_function.audit]
}

resource "aws_scheduler_schedule" "audit" {
  count      = var.lab_mode ? 0 : 1
  name       = local.name
  group_name = aws_scheduler_schedule_group.audit[0].name
  state      = "ENABLED"
  schedule_expression = local.demo ? format(
    "at(%s)", formatdate("YYYY-MM-DD'T'hh:mm:ss", timeadd(time_static.demo[0].rfc3339, "${var.delay_minutes}m"))
  ) : local.daily.ScheduleExpression
  schedule_expression_timezone = local.demo ? "UTC" : local.daily.ScheduleExpressionTimezone

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_function.audit.arn
    role_arn = aws_iam_role.scheduler[0].arn
    input    = local.daily.Target.Input
  }

  depends_on = [aws_iam_role_policy.invoke, aws_sns_topic_subscription.email]
}

output "schedule" {
  value = var.lab_mode ? "${aws_cloudwatch_event_rule.lab[0].schedule_expression} UTC" : "${aws_scheduler_schedule.audit[0].schedule_expression} ${aws_scheduler_schedule.audit[0].schedule_expression_timezone}"
}

output "schedule_arn" {
  value = var.lab_mode ? aws_cloudwatch_event_rule.lab[0].arn : aws_scheduler_schedule.audit[0].arn
}
