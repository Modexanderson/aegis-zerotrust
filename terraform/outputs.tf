output "auth0_resource_server_id" {
  description = "Auth0 API resource server identifier."
  value       = module.auth0_identity.resource_server_id
}

output "worker_m2m_client_id" {
  description = "Auth0 M2M client ID used by EKS worker pools for RFC 8693 token exchange."
  value       = module.auth0_identity.worker_m2m_client_id
}

output "security_event_store_table" {
  description = "DynamoDB table storing the SHA-256 hash-chained CQRS security ledger."
  value       = module.aws_eks_security_plane.event_store_table_name
}

output "eks_worker_irsa_role_arn" {
  description = "IAM Role ARN annotated onto Kubernetes ServiceAccount for zero-secret AWS access."
  value       = module.aws_eks_security_plane.worker_irsa_role_arn
}
