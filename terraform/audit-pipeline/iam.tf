resource "aws_iam_role" "audit" {
  count = var.lab_mode ? 0 : 1
  name  = "${local.name}-lambda-${var.region}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "audit" {
  count = var.lab_mode ? 0 : 1
  name  = "read-inventory-and-notify"
  role  = aws_iam_role.audit[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.audit.arn}:*"
      },
      {
        Effect    = "Allow"
        Action    = "events:PutEvents"
        Resource  = "arn:${local.partition}:events:${var.region}:${local.account}:event-bus/default"
        Condition = { StringEquals = { "events:source" = "custom.cis.audit" } }
      },
      {
        Effect   = "Allow"
        Action   = "sns:Publish"
        Resource = aws_sns_topic.audit.arn
      },
      {
        Effect   = "Allow"
        Action   = ["ec2:DescribeRegions", "cloudfront:ListDistributions"]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = "cloudfront:GetDistributionConfig"
        Resource = "arn:${local.partition}:cloudfront::${local.account}:distribution/*"
      },
      {
        Effect = "Allow"
        Action = [
          "rds:DescribeDBInstances", "cloudtrail:DescribeTrails",
          "ec2:DescribeVpcs", "ec2:DescribeSecurityGroups", "ec2:DescribeSecurityGroupRules",
          "ec2:DescribeNetworkInterfaces", "elasticloadbalancing:DescribeLoadBalancers",
          "elasticloadbalancing:DescribeLoadBalancerAttributes", "elasticloadbalancing:DescribeListeners",
          "cloudwatch:DescribeAlarms", "kms:ListKeys"
        ]
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = local.regions } }
      },
      {
        Effect = "Allow"
        Action = [
          "logs:DescribeLogGroups", "logs:DescribeMetricFilters", "logs:DescribeDeliverySources",
          "logs:DescribeDeliveryDestinations", "logs:DescribeDeliveries"
        ]
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = distinct(concat(local.regions, ["us-east-1"])) } }
      },
      {
        Effect = "Allow"
        Action = [
          "cloudtrail:GetTrail", "cloudtrail:GetTrailStatus", "cloudtrail:GetEventSelectors",
          "kms:DescribeKey", "kms:GetKeyRotationStatus", "sns:GetTopicAttributes", "sns:ListSubscriptionsByTopic"
        ]
        Resource = [
          "arn:${local.partition}:cloudtrail:*:${local.account}:trail/*",
          "arn:${local.partition}:kms:*:${local.account}:key/*",
          "arn:${local.partition}:sns:*:${local.account}:*"
        ]
        Condition = { StringEquals = { "aws:RequestedRegion" = local.regions } }
      },
      {
        Effect = "Allow"
        Action = "apigateway:GET"
        Resource = [
          for path in ["restapis", "restapis/*/stages", "apis", "apis/*/stages"] :
          "arn:${local.partition}:apigateway:*::/${path}"
        ]
        Condition = { StringEquals = { "aws:RequestedRegion" = local.regions } }
      },
      {
        Effect    = "Allow"
        Action    = ["s3:GetBucketLocation", "s3:GetBucketPublicAccessBlock", "s3:GetBucketPolicyStatus"]
        Resource  = "arn:${local.partition}:s3:::*"
        Condition = { StringEquals = { "s3:ResourceAccount" = local.account } }
      }
    ]
  })
}
