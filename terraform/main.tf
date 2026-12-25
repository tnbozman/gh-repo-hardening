# github_repository is deliberately not managed here. Terraform would then own the
# repositories themselves, and a bad edit could rename, archive or delete one. Secret
# scanning, the only hardening setting on that resource, is set by scripts/harden.py.

locals {
  config = jsondecode(file(var.config_file))

  # Each repo's own settings replace the defaults one key at a time.
  repos = {
    for name, repo in local.config.repos : name => merge(local.config.defaults, repo)
    if repo.enabled
  }

  release_environments = {
    for name, repo in local.repos : name => repo.release_environment
    if repo.release_environment != null
  }

  # App ID of GitHub Actions. Tying required checks to it stops another token from
  # posting a passing status with the same name.
  github_actions_app_id = 15368
}

resource "github_repository_ruleset" "default_branch" {
  for_each = local.repos

  repository  = each.key
  name        = "hardening: default branch"
  target      = "branch"
  enforcement = "active"

  conditions {
    ref_name {
      include = ["~DEFAULT_BRANCH"]
      exclude = []
    }
  }

  rules {
    deletion         = true
    non_fast_forward = true

    pull_request {
      required_approving_review_count = each.value.required_approvals
      dismiss_stale_reviews_on_push   = true
      require_last_push_approval      = each.value.required_approvals > 0
    }

    dynamic "required_status_checks" {
      for_each = length(each.value.required_checks) > 0 ? [each.value.required_checks] : []

      content {
        strict_required_status_checks_policy = true

        dynamic "required_check" {
          for_each = required_status_checks.value

          content {
            context        = required_check.value
            integration_id = local.github_actions_app_id
          }
        }
      }
    }
  }
}

# New tags can still be created. Existing ones cannot be moved or deleted.
resource "github_repository_ruleset" "tags" {
  for_each = local.repos

  repository  = each.key
  name        = "hardening: tags"
  target      = "tag"
  enforcement = "active"

  conditions {
    ref_name {
      include = ["~ALL"]
      exclude = [for tag in each.value.floating_tags : "refs/tags/${tag}"]
    }
  }

  rules {
    update           = true
    deletion         = true
    non_fast_forward = true
  }
}

resource "github_actions_repository_permissions" "this" {
  for_each = local.repos

  repository           = each.key
  enabled              = true
  allowed_actions      = "selected"
  sha_pinning_required = each.value.sha_pinning

  allowed_actions_config {
    github_owned_allowed = true
    verified_allowed     = false
    patterns_allowed     = each.value.allowed_action_patterns
  }
}

resource "github_workflow_repository_permissions" "this" {
  for_each = local.repos

  repository                       = each.key
  default_workflow_permissions     = "read"
  can_approve_pull_request_reviews = false
}

resource "github_repository_vulnerability_alerts" "this" {
  for_each = local.repos

  repository = each.key
  enabled    = true
}

resource "github_repository_dependabot_security_updates" "this" {
  for_each = local.repos

  repository = each.key
  enabled    = true

  depends_on = [github_repository_vulnerability_alerts.this]
}

resource "github_repository_environment" "release" {
  for_each = local.release_environments

  repository          = each.key
  environment         = each.value.name
  can_admins_bypass   = false
  prevent_self_review = false

  reviewers {
    users = each.value.reviewer_ids
  }

  deployment_branch_policy {
    protected_branches     = false
    custom_branch_policies = true
  }
}

resource "github_repository_environment_deployment_policy" "release_tags" {
  for_each = local.release_environments

  repository  = each.key
  environment = github_repository_environment.release[each.key].environment
  tag_pattern = each.value.tag_pattern
}
