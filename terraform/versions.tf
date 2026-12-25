terraform {
  required_version = ">= 1.6.0"

  required_providers {
    auth0 = {
      source  = "auth0/auth0"
      version = "~> 1.4.0"
    }
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.50"
    }
  }
}
