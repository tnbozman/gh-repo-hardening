terraform {
  required_version = ">= 1.10.0"

  required_providers {
    github = {
      source  = "integrations/github"
      version = "6.13.0"
    }
  }
}

# The token comes from the GITHUB_TOKEN environment variable. Never put it in a file here.
provider "github" {
  owner    = local.config.owner
  base_url = var.github_base_url
}
