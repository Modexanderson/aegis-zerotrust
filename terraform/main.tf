provider "aws" {
  region                      = var.aws_region
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
}

provider "auth0" {
  domain        = var.auth0_domain
  client_id     = "terraform-bootstrap-client-id"
  client_secret = "terraform-bootstrap-client-secret"
}

module "auth0_identity" {
  source                = "./modules/auth0_zerotrust"
  environment           = var.environment
  platform_api_audience = var.platform_api_audience
  entra_tenant_domain   = var.entra_tenant_domain
  entra_client_id       = var.entra_client_id
  entra_client_secret   = var.entra_client_secret
}

module "aws_eks_security_plane" {
  source                   = "./modules/aws_eks_zerotrust"
  environment              = var.environment
  eks_oidc_provider_arn    = var.eks_oidc_provider_arn
  eks_oidc_issuer_hostpath = var.eks_oidc_issuer_hostpath
}
