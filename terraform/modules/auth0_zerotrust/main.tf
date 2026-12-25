terraform {
  required_providers {
    auth0 = {
      source  = "auth0/auth0"
      version = "~> 1.4.0"
    }
  }
}

variable "environment" {
  type = string
}

variable "platform_api_audience" {
  type = string
}

variable "entra_tenant_domain" {
  type = string
}

variable "entra_client_id" {
  type = string
}

variable "entra_client_secret" {
  type      = string
  sensitive = true
}

# 1. Central Zero Trust Microservices Resource Server (10-Minute / 600s Access Token Lifetime)
resource "auth0_resource_server" "platform_api" {
  name                                            = "Aegis Zero Trust Platform API (${var.environment})"
  identifier                                      = var.platform_api_audience
  signing_alg                                     = "RS256"
  allow_offline_access                            = false
  token_lifetime                                  = 600
  token_lifetime_for_web                          = 600
  skip_consent_for_verifiable_first_party_clients = true
  enforce_policies                                = true
  token_dialect                                   = "access_token_authz"
}

resource "auth0_resource_server_scopes" "platform_scopes" {
  resource_server_identifier = auth0_resource_server.platform_api.identifier

  scopes {
    name        = "jobs:submit"
    description = "Authorize creation of a scoped ExecutionGrant for asynchronous batch jobs"
  }

  scopes {
    name        = "sts:token-exchange"
    description = "M2M workload scope permitting RFC 8693 checkpoint stage token exchange"
  }

  scopes {
    name        = "datasets:read"
    description = "Read tenant-scoped analytical datasets"
  }

  scopes {
    name        = "warehouse:write"
    description = "Commit processed job outputs to tenant data warehouse"
  }

  scopes {
    name        = "telemetry:write"
    description = "Ingest DPoP/JWK-bound unattended device telemetry"
  }

  scopes {
    name        = "security:revoke"
    description = "Publish immediate principal or grant revocations across the security plane"
  }

  scopes {
    name        = "security:audit"
    description = "Read immutable CQRS security event ledger projections"
  }
}

# 2. Interactive User Web/SPA Application (OIDC Authorization Code + PKCE, No Implicit Tokens)
resource "auth0_client" "web_spa" {
  name                = "aegis-portal-spa-${var.environment}"
  app_type            = "spa"
  oidc_conformant     = true
  is_first_party      = true
  grant_types         = ["authorization_code", "refresh_token"]
  token_endpoint_auth_method = "none"

  jwt_configuration {
    alg                 = "RS256"
    lifetime_in_seconds = 600
  }

  refresh_token {
    rotation_type                = "rotating"
    expiration_type              = "expiring"
    token_lifetime               = 28800
    idle_token_lifetime          = 3600
    leeway                       = 15
    infinite_token_lifetime      = false
    infinite_idle_token_lifetime = false
  }
}

# 3. EKS Background Worker Pool M2M Identity (Least-Privilege: sts:token-exchange ONLY)
resource "auth0_client" "worker_pool_m2m" {
  name                       = "aegis-eks-worker-pool-m2m-${var.environment}"
  app_type                   = "non_interactive"
  oidc_conformant            = true
  is_first_party             = true
  grant_types                = ["client_credentials"]
  token_endpoint_auth_method = "client_secret_post"

  jwt_configuration {
    alg                 = "RS256"
    lifetime_in_seconds = 300
  }
}

resource "auth0_client_grant" "worker_sts_grant" {
  client_id  = auth0_client.worker_pool_m2m.id
  audience   = auth0_resource_server.platform_api.identifier
  scopes     = ["sts:token-exchange"]
  depends_on = [auth0_resource_server_scopes.platform_scopes]
}

# 4. Enterprise Federation with Microsoft Entra ID (Azure AD WAAD)
resource "auth0_connection" "microsoft_entra_id" {
  name     = "entra-id-${var.environment}"
  strategy = "waad"

  options {
    domain                 = var.entra_tenant_domain
    client_id              = var.entra_client_id
    client_secret          = var.entra_client_secret
    use_wsfed              = false
    waad_protocol          = "openid-connect"
    api_enable_users       = true
    basic_profile          = true
    ext_groups             = true
    should_trust_email_verified_connection = "always_set_emails_as_verified"
  }
}

# 5. Auth0 Post-Login Action Enforcing Zero Trust Claims Contract
resource "auth0_action" "enrich_zerotrust_claims" {
  name    = "aegis-enrich-zerotrust-claims-${var.environment}"
  runtime = "node18"
  deploy  = true

  supported_triggers {
    id      = "post-login"
    version = "v3"
  }

  code = <<-EOT
    exports.onExecutePostLogin = async (event, api) => {
      const ns = "https://aegis.zt";
      const tenantId = event.organization?.id || event.user.app_metadata?.tenant_id;
      if (!tenantId) {
        api.access.deny("Zero Trust policy violation: principal lacks bound tenant_id");
        return;
      }
      api.accessToken.setCustomClaim(`$${ns}/tenant_id`, tenantId);
      api.accessToken.setCustomClaim(`$${ns}/roles`, event.authorization?.roles || []);
      api.accessToken.setCustomClaim(`$${ns}/token_type`, "user_access");
    };
  EOT
}

output "resource_server_id" {
  value = auth0_resource_server.platform_api.id
}

output "worker_m2m_client_id" {
  value = auth0_client.worker_pool_m2m.client_id
}
