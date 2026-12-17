mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_resource "aws_cloudwatch_event_rule" {
    defaults = { arn = "arn:aws:events:us-east-1:123456789012:rule/nt542-audit-pipeline" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/offline" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:123456789012:function:nt542-audit-pipeline" }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:us-east-1:123456789012:nt542-audit-pipeline" }
  }
}

mock_provider "time" {
  mock_resource "time_static" {
    defaults = { rfc3339 = "2026-12-14T23:59:00Z" }
  }
}

variables {
  email = "audit@example.invalid"
}

run "demo" {
  command = apply
  assert {
    condition     = output.schedule == "at(2026-12-15T00:02:00) UTC"
    error_message = "Expected a single run three minutes after creation."
  }
  assert {
    condition = (
      jsondecode(aws_scheduler_schedule.audit[0].target[0].input).mode == "scheduled" &&
      aws_scheduler_schedule.audit[0].target[0].arn == aws_lambda_function.audit.arn &&
      aws_lambda_function.audit.environment[0].variables["AUDIT_DISCOVERY"] == "true" &&
      aws_lambda_function.audit.environment[0].variables["AUDIT_TOPIC_ARN"] == aws_sns_topic_subscription.email.topic_arn &&
      aws_sns_topic_subscription.email.endpoint == var.email &&
      aws_lambda_function.audit.handler == "handler.handler" &&
      contains(keys(local.sources), "reporting/runtime.py") &&
      contains(keys(local.sources), "handler.py")
    )
    error_message = "Check the Lambda package, schedule payload and SNS wiring."
  }
}

run "daily" {
  command = apply
  variables {
    mode          = "daily"
    audit_regions = ["us-west-2", "us-east-1"]
  }
  assert {
    condition     = output.schedule == "cron(0 15 * * ? *) Asia/Ho_Chi_Minh" && length(time_static.demo) == 0
    error_message = "Daily mode must use the repository schedule without a second demo timer."
  }
  assert {
    condition     = aws_lambda_function.audit.environment[0].variables["AUDIT_REGIONS"] == "us-east-1,us-west-2"
    error_message = "The configured regions must reach the handler."
  }
}

run "lab_demo" {
  command = apply
  variables {
    lab_mode = true
  }
  assert {
    condition = (
      length(aws_iam_role.audit) + length(aws_iam_role_policy.audit) +
      length(aws_iam_role.scheduler) + length(aws_iam_role_policy.invoke) +
      length(aws_scheduler_schedule_group.audit) + length(aws_scheduler_schedule.audit) == 0 &&
      aws_lambda_function.audit.role == "arn:aws:iam::123456789012:role/LabRole" &&
      aws_lambda_function.audit.environment[0].variables["AUTO_REMEDIATE_CIS_4_5"] == "false"
    )
    error_message = "Lab mode must reuse LabRole without creating roles, policies or Scheduler resources."
  }
  assert {
    condition = (
      output.schedule == "cron(02 00 15 12 ? 2026) UTC" &&
      aws_lambda_permission.lab[0].source_arn == aws_cloudwatch_event_rule.lab[0].arn &&
      aws_cloudwatch_event_target.lab[0].arn == aws_lambda_function.audit.arn &&
      jsondecode(aws_cloudwatch_event_target.lab[0].input).mode == "scheduled" &&
      aws_lambda_function.audit.environment[0].variables["AUDIT_TOPIC_ARN"] == aws_sns_topic_subscription.email.topic_arn
    )
    error_message = "Check lab demo timing, invocation permission, payload and SNS target."
  }
}

run "lab_daily" {
  command = apply
  variables {
    lab_mode = true
    mode     = "daily"
  }
  assert {
    condition     = output.schedule == "cron(0 8 * * ? *) UTC" && length(time_static.demo) == 0
    error_message = "Lab daily audit must run at 15:00 Vietnam time."
  }
}
