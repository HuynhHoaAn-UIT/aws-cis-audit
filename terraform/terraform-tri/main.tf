# Hạ tầng kiểm thử AWS Academy Learner Lab cho 6 control CIS v7.0.0 của Huỳnh Minh Trí:
# - RDS:        3.2.3 (PubliclyAccessible), 3.2.4 (MultiAZ)
# - KMS:        4.6   (Customer-managed symmetric CMK automatic rotation)
# - Monitoring: 5.3   (Root usage), 5.4 (IAM policy changes), 5.10 (Security group changes)
#
# Lưu ý Learner Lab: không tạo IAM Role mới, tái sử dụng trực tiếp LabRole có sẵn.

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  lab_role_arn = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:role/${var.lab_role_name}"
  common_tags = {
    Project    = "nt542-cis-audit"
    AuditOwner = "tri"
    ManagedBy  = "terraform"
  }
}

module "rds" {
  source              = "./rds"
  identifier          = "${var.lab_name}-db"
  existing_subnet_ids = var.existing_subnet_ids
  hardened            = var.hardened
  tags                = local.common_tags
}

module "kms" {
  source   = "./kms"
  lab_name = var.lab_name
  hardened = coalesce(var.kms_rotation_enabled, var.hardened)
  tags     = local.common_tags
}

module "ec2" {
  source    = "./ec2"
  lab_name  = var.lab_name
  vpc_id    = module.rds.vpc_id
  subnet_id = module.rds.primary_subnet_id
  hardened  = var.hardened
  tags      = local.common_tags
}

module "monitoring" {
  source                   = "./monitoring"
  lab_name                 = var.lab_name
  email                    = var.email
  hardened                 = var.hardened
  existing_log_bucket      = var.existing_log_bucket
  attach_cloudtrail_logs   = var.attach_cloudtrail_logs
  cloudtrail_logs_role_arn = local.lab_role_arn
  tags                     = local.common_tags
}
