terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.50"
    }
  }
}

variable "environment" {
  type = string
}

variable "eks_oidc_provider_arn" {
  type = string
}

variable "eks_oidc_issuer_hostpath" {
  type = string
}

# 1. Customer-Managed AWS KMS Key (Auto-Rotating) for Ledger Encryption & STS Grant Signing
resource "aws_kms_key" "zerotrust_ledger" {
  description             = "Aegis Zero Trust CQRS Event Store & Grant Envelope KMS Key (${var.environment})"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

resource "aws_kms_alias" "zerotrust_ledger" {
  name          = "alias/aegis-zerotrust-ledger-${var.environment}"
  target_key_id = aws_kms_key.zerotrust_ledger.key_id
}

# 2. Immutable CQRS & Event-Sourcing Security Ledger (DynamoDB + PITR + KMS SSE)
resource "aws_dynamodb_table" "security_event_store" {
  name         = "aegis-security-event-store-${var.environment}"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "PK"
  range_key    = "SK"

  attribute {
    name = "PK"
    type = "S"
  }

  attribute {
    name = "SK"
    type = "S"
  }

  attribute {
    name = "GSI1PK"
    type = "S"
  }

  attribute {
    name = "GSI1SK"
    type = "S"
  }

  global_secondary_index {
    name            = "EventTypeChronologicalIndex"
    hash_key        = "GSI1PK"
    range_key       = "GSI1SK"
    projection_type = "ALL"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.zerotrust_ledger.arn
  }
}

# 3. Secrets Manager Store for M2M Bootstrap Credentials
resource "aws_secretsmanager_secret" "worker_m2m_credentials" {
  name                    = "aegis/${var.environment}/eks-worker-m2m-credentials"
  kms_key_id              = aws_kms_key.zerotrust_ledger.arn
  recovery_window_in_days = 7
}

# 4. EKS IRSA Workload Identity (Zero Static AWS Access Keys in Pods)
data "aws_iam_policy_document" "worker_irsa_assume_role" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [var.eks_oidc_provider_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "${var.eks_oidc_issuer_hostpath}:sub"
      values   = ["system:serviceaccount:zerotrust-platform:aegis-worker-sa"]
    }

    condition {
      test     = "StringEquals"
      variable = "${var.eks_oidc_issuer_hostpath}:aud"
      values   = ["sts.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "eks_worker_irsa" {
  name               = "aegis-zerotrust-eks-worker-irsa-${var.environment}"
  assume_role_policy = data.aws_iam_policy_document.worker_irsa_assume_role.json
}

data "aws_iam_policy_document" "worker_least_privilege" {
  statement {
    sid    = "AppendAndQuerySecurityLedger"
    effect = "Allow"
    actions = [
      "dynamodb:PutItem",
      "dynamodb:GetItem",
      "dynamodb:Query",
    ]
    resources = [
      aws_dynamodb_table.security_event_store.arn,
      "${aws_dynamodb_table.security_event_store.arn}/index/*",
    ]
  }

  statement {
    sid    = "ReadBootstrapM2MSecret"
    effect = "Allow"
    actions = [
      "secretsmanager:GetSecretValue",
    ]
    resources = [aws_secretsmanager_secret.worker_m2m_credentials.arn]
  }

  statement {
    sid    = "UseLedgerKMSKey"
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:GenerateDataKey",
    ]
    resources = [aws_kms_key.zerotrust_ledger.arn]
  }
}

resource "aws_iam_role_policy" "eks_worker_least_privilege" {
  name   = "aegis-worker-least-privilege"
  role   = aws_iam_role.eks_worker_irsa.id
  policy = data.aws_iam_policy_document.worker_least_privilege.json
}

output "event_store_table_name" {
  value = aws_dynamodb_table.security_event_store.name
}

output "worker_irsa_role_arn" {
  value = aws_iam_role.eks_worker_irsa.arn
}
