output "region" {
  value = var.region
}

output "db_identifier" {
  value = module.rds.identifier
}

output "trail_arn" {
  value = module.cloudtrail.trail_arn
}

output "log_bucket" {
  value = module.cloudtrail.log_bucket
}
