output "trail_arn" {
  value = aws_cloudtrail.tri.arn
}

output "log_group_name" {
  value = aws_cloudwatch_log_group.trail.name
}

output "sns_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "alarm_names" {
  value = sort([for a in aws_cloudwatch_metric_alarm.cis : a.alarm_name])
}
