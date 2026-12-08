terraform {
  required_version = ">= 1.5.0, < 2.0.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.region
}

module "rds" {
  source              = "./rds"
  existing_subnet_ids = var.existing_subnet_ids
  identifier          = "${var.lab_name}-db"
}

module "cloudtrail" {
  source              = "./cloudtrail"
  existing_log_bucket = var.existing_log_bucket
  trail_name          = "${var.lab_name}-trail"
}
