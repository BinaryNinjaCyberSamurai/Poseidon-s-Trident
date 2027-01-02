terraform {
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
  }
}

# This signs in the same way as the AWS CLI: with "aws sso login", a profile or
# environment variables. Keys never belong in these files.
provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project = "poseidons-trident"
    }
  }
}
