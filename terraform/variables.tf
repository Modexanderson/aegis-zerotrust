variable "environment" {
  type        = string
  description = "Deployment environment (dev, staging, prod)."
  default     = "prod"
}

variable "aws_region" {
  type        = string
  description = "Primary AWS region hosting EKS and the CQRS security ledger."
  default     = "ca-central-1"
}

variable "auth0_domain" {
  type        = string
  description = "Auth0 tenant domain."
  default     = "enterprise-zt.ca.auth0.com"
}

variable "platform_api_audience" {
  type        = string
  description = "Canonical OAuth2 audience identifier for microservices."
  default     = "https://api.platform.internal"
}

variable "entra_tenant_domain" {
  type        = string
  description = "Federated Microsoft Entra ID primary domain."
  default     = "corp.example.com"
}

variable "entra_client_id" {
  type        = string
  description = "Microsoft Entra ID enterprise app client ID."
  default     = "00000000-0000-0000-0000-000000000000"
}

variable "entra_client_secret" {
  type        = string
  description = "Microsoft Entra ID enterprise app client secret."
  sensitive   = true
  default     = "placeholder-federation-secret"
}

variable "eks_oidc_provider_arn" {
  type        = string
  description = "ARN of the AWS EKS OIDC provider for IRSA pod identity."
  default     = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.ca-central-1.amazonaws.com/id/EXAMPLE0000"
}

variable "eks_oidc_issuer_hostpath" {
  type        = string
  description = "EKS OIDC issuer host/path without https:// scheme."
  default     = "oidc.eks.ca-central-1.amazonaws.com/id/EXAMPLE0000"
}
