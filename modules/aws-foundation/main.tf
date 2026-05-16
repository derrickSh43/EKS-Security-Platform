locals {
  bucket_name = coalesce(
    var.evidence_bucket_name,
    lower(replace("${var.name_prefix}-${var.aws_region}-${substr(sha1(var.cluster_name), 0, 8)}-${var.account_id}-security", "_", "-"))
  )

  falcosidekick_service_account_name = "falco-falcosidekick"

  service_accounts = {
    falco = {
      namespace = var.falco_namespace
      names = [
        var.falco_service_account_name,
        local.falcosidekick_service_account_name
      ]
    }
    data_pipeline = {
      namespace = var.security_namespace
      names     = [var.data_pipeline_service_account_name]
    }
    agent_harness = {
      namespace = var.security_namespace
      names     = [var.agent_harness_service_account_name]
    }
    prowler = {
      namespace = var.security_namespace
      names     = [var.prowler_service_account_name]
    }
  }

  evidence_bucket_arn      = aws_s3_bucket.evidence.arn
  evidence_bucket_objects  = "${aws_s3_bucket.evidence.arn}/*"
  audit_log_group_patterns = ["${var.audit_log_group_arn}:*"]
}

resource "aws_s3_bucket" "evidence" {
  bucket        = local.bucket_name
  force_destroy = false

  tags = merge(var.tags, {
    Name      = local.bucket_name
    Component = "eks-security-platform"
  })
}

resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  rule {
    id     = "expire-old-triage-evidence"
    status = "Enabled"

    expiration {
      days = var.evidence_retention_days
    }
  }
}

resource "aws_sqs_queue" "dead_letter" {
  name                      = "${var.name_prefix}-security-platform-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true

  tags = merge(var.tags, {
    Name      = "${var.name_prefix}-security-platform-dlq"
    Component = "eks-security-platform"
  })
}

resource "aws_sqs_queue" "evidence" {
  name                       = "${var.name_prefix}-security-platform-queue"
  visibility_timeout_seconds = var.evidence_queue_visibility_seconds
  message_retention_seconds  = var.evidence_queue_retention_seconds
  receive_wait_time_seconds  = var.evidence_queue_receive_wait_seconds
  sqs_managed_sse_enabled    = true

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dead_letter.arn
    maxReceiveCount     = 5
  })

  tags = merge(var.tags, {
    Name      = "${var.name_prefix}-security-platform-queue"
    Component = "eks-security-platform"
  })
}

resource "aws_ecr_repository" "data_pipeline" {
  name                 = "${var.name_prefix}/data-pipeline"
  image_tag_mutability = "MUTABLE"

  encryption_configuration {
    encryption_type = "AES256"
  }

  image_scanning_configuration {
    scan_on_push = true
  }

  tags = merge(var.tags, {
    Name      = "${var.name_prefix}/data-pipeline"
    Component = "eks-security-platform"
  })
}

resource "aws_ecr_repository" "agent_harness" {
  name                 = "${var.name_prefix}/agent-harness"
  image_tag_mutability = "MUTABLE"

  encryption_configuration {
    encryption_type = "AES256"
  }

  image_scanning_configuration {
    scan_on_push = true
  }

  tags = merge(var.tags, {
    Name      = "${var.name_prefix}/agent-harness"
    Component = "eks-security-platform"
  })
}

resource "aws_ecr_lifecycle_policy" "data_pipeline" {
  repository = aws_ecr_repository.data_pipeline.name

  policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Keep the last 20 images"
        selection = {
          tagStatus   = "any"
          countType   = "imageCountMoreThan"
          countNumber = 20
        }
        action = {
          type = "expire"
        }
      }
    ]
  })
}

resource "aws_ecr_lifecycle_policy" "agent_harness" {
  repository = aws_ecr_repository.agent_harness.name

  policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Keep the last 20 images"
        selection = {
          tagStatus   = "any"
          countType   = "imageCountMoreThan"
          countNumber = 20
        }
        action = {
          type = "expire"
        }
      }
    ]
  })
}

resource "aws_iam_role" "irsa" {
  for_each = local.service_accounts

  name = substr("${var.name_prefix}-${each.key}-irsa", 0, 64)

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRoleWithWebIdentity"
        Effect = "Allow"
        Principal = {
          Federated = var.oidc_provider_arn
        }
        Condition = {
          StringEquals = {
            "${var.oidc_provider_path}:aud" = "sts.amazonaws.com"
            "${var.oidc_provider_path}:sub" = [
              for name in each.value.names : "system:serviceaccount:${each.value.namespace}:${name}"
            ]
          }
        }
      }
    ]
  })

  tags = merge(var.tags, {
    Name      = substr("${var.name_prefix}-${each.key}-irsa", 0, 64)
    Component = "eks-security-platform"
  })
}

resource "aws_iam_role_policy" "falco_cloudwatch" {
  name = "read-eks-audit-logs"
  role = aws_iam_role.irsa["falco"].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DescribeLogs"
        Effect = "Allow"
        Action = [
          "logs:DescribeLogGroups",
          "logs:DescribeLogStreams"
        ]
        Resource = "*"
      },
      {
        Sid    = "SendFalcoEventsToSqs"
        Effect = "Allow"
        Action = [
          "sqs:GetQueueAttributes",
          "sqs:SendMessage"
        ]
        Resource = aws_sqs_queue.evidence.arn
      },
      {
        Sid    = "ReadEksAuditLogs"
        Effect = "Allow"
        Action = [
          "logs:FilterLogEvents",
          "logs:GetLogEvents"
        ]
        Resource = local.audit_log_group_patterns
      }
    ]
  })
}

resource "aws_iam_role_policy" "data_pipeline" {
  name = "write-evidence"
  role = aws_iam_role.irsa["data_pipeline"].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "WriteEvidence"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject"
        ]
        Resource = local.evidence_bucket_objects
      },
      {
        Sid    = "ListEvidenceBucket"
        Effect = "Allow"
        Action = [
          "s3:ListBucket"
        ]
        Resource = local.evidence_bucket_arn
      },
    ]
  })
}

resource "aws_iam_role_policy" "agent_harness" {
  name = "consume-analysis-and-write-results"
  role = aws_iam_role.irsa["agent_harness"].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadWriteEvidence"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject"
        ]
        Resource = local.evidence_bucket_objects
      },
      {
        Sid    = "ListEvidenceBucket"
        Effect = "Allow"
        Action = [
          "s3:ListBucket"
        ]
        Resource = local.evidence_bucket_arn
      },
      {
        Sid    = "ConsumeAnalysisMessages"
        Effect = "Allow"
        Action = [
          "sqs:ChangeMessageVisibility",
          "sqs:DeleteMessage",
          "sqs:GetQueueAttributes",
          "sqs:ReceiveMessage"
        ]
        Resource = aws_sqs_queue.evidence.arn
      }
    ]
  })
}

resource "aws_iam_role_policy" "prowler_write_findings" {
  name = "write-prowler-findings"
  role = aws_iam_role.irsa["prowler"].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "WriteFindings"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject"
        ]
        Resource = local.evidence_bucket_objects
      },
      {
        Sid    = "ListEvidenceBucket"
        Effect = "Allow"
        Action = [
          "s3:ListBucket"
        ]
        Resource = local.evidence_bucket_arn
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "prowler_managed" {
  for_each = toset(var.prowler_aws_managed_policy_arns)

  role       = aws_iam_role.irsa["prowler"].name
  policy_arn = each.value
}
