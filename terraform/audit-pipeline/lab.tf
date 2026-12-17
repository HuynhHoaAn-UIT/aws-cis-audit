# Scheduled rules use UTC and accept a Lambda resource policy instead of a scheduler role.
locals {
  lab_instant = local.demo && var.lab_mode ? timeadd(time_static.demo[0].rfc3339, "${var.delay_minutes}m") : null
}

resource "aws_cloudwatch_event_rule" "lab" {
  count = var.lab_mode ? 1 : 0
  name  = local.name
  state = "ENABLED"
  # Include the year for a single demo invocation. 08:00 UTC is 15:00 in Vietnam.
  schedule_expression = local.demo ? format(
    "cron(%s)", formatdate("mm hh D M '?' YYYY", local.lab_instant)
  ) : "cron(0 8 * * ? *)"
}

resource "aws_lambda_permission" "lab" {
  count         = var.lab_mode ? 1 : 0
  statement_id  = "AllowLabAuditRule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.audit.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.lab[0].arn
}

resource "aws_cloudwatch_event_target" "lab" {
  count     = var.lab_mode ? 1 : 0
  rule      = aws_cloudwatch_event_rule.lab[0].name
  target_id = "ScheduledAudit"
  arn       = aws_lambda_function.audit.arn
  input = jsonencode({
    mode         = "scheduled"
    schedule_arn = aws_cloudwatch_event_rule.lab[0].arn
  })
  depends_on = [aws_lambda_permission.lab, aws_sns_topic_subscription.email]
}
