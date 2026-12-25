# gh-repo-hardening

Hardens the public repositories of a personal GitHub account against supply chain attacks such as Shai-Hulud, the Trivy compromise and AI Hulud, and checks every day that they stay hardened.

- **Terraform** (`terraform/`) sets everything the [GitHub provider](https://registry.terraform.io/providers/integrations/github/6.13.0/docs) supports.
- **`scripts/harden.py`** sets what only the GitHub API can, and checks both halves. It uses only the Python standard library.
- **`config/repos.json`** lists the repositories and the policy. Both tools read it.

## What it enforces

| Attack | Setting | Set by |
| --- | --- | --- |
| Pushing straight to the default branch | Pull request required, no force push or deletion, nobody can bypass | Terraform |
| Moving a release tag to malicious code | Existing tags cannot be moved or deleted | Terraform |
| Replacing files in a release | Immutable releases | API |
| A compromised third-party action | Full commit SHAs, and only GitHub's actions, your own, and ones you list | Terraform |
| `pull_request_target` running a fork's code with secrets | Actions policy that allows only listed events | API |
| Strangers starting workflows | Approval for every outside contributor | API |
| Abuse of the workflow token | Read-only by default, cannot approve pull requests | Terraform |
| Stolen publishing credentials | Optional release environment with a reviewer, limited to release tags | Terraform |
| Leaked secrets and vulnerable code | Secret scanning, push protection and CodeQL (API), Dependabot (Terraform), private vulnerability reporting (API) | Both |
| Unknown runners, deploy keys, webhooks or collaborators | Reported by the check | Detection only |
| Planted AI agent or editor configs, or workflow changes on forgotten branches | Reported by the check | Detection only |

## First run

You need Terraform 1.10 or later, Python 3.10 or later, and `make`.

1. Create a [fine-grained token](https://github.com/settings/personal-access-tokens/new) with a short expiry, limited to the repositories you are hardening. Give it **Administration: read and write**, and **read** on Actions, Contents, Pull requests and Webhooks.
2. Put it in your shell without saving it to your history: `read -rs GITHUB_TOKEN && export GITHUB_TOKEN`
3. `make preflight` lists workflows that would stop working. Fix those first.
4. `make plan` shows every change. It changes nothing.
5. `make apply` makes the changes. Terraform asks first; the API script then runs without asking.
6. `make check` confirms the result.

This token can weaken every repository it covers, and this repository is public. Do not store it as a repository secret.

Terraform keeps its state in `terraform/terraform.tfstate` on your machine, and git ignores it. Back it up. If you lose it, delete the two `hardening:` rulesets in each repository and apply again.

## Adding a repository

Set `"enabled": true` for it in `config/repos.json`. Start with one or two, because GitHub offers no trial mode for personal accounts. `python3 scripts/harden.py preflight --all` covers every listed repository, including ones not enabled yet.

A setting given for one repository replaces the default. For `approved`, give all five lists.

| Setting | Meaning |
| --- | --- |
| `required_approvals` | Approvals needed to merge. Keep 0 if you are the only maintainer, since you cannot approve your own pull requests. |
| `required_checks` | GitHub Actions job names that must pass. A name that never runs blocks every merge. |
| `floating_tags` | Tags that may move, such as `v1`. |
| `allowed_action_patterns` | Third-party actions to allow, such as `hashicorp/setup-terraform@*`. |
| `sha_pinning` | Require full commit SHAs. Terraform cannot turn this off again, so use the repository's settings page for that. |
| `allowed_events` | Events that may start a workflow. |
| `require_lockfile` | Require a workflow lockfile. Add the file first, or workflows stop. |
| `codeql_default_setup` | Set to `false` if the repository has its own CodeQL workflow, or no code that CodeQL supports. |
| `release_environment` | `null`, or `{"name": "release", "reviewer_ids": [123], "tag_pattern": "v*"}`. |
| `approved` | Known collaborators, deploy key IDs, webhook IDs, runner IDs and auto-run files. The check prints the values to paste in. |

Disabling or removing a repository makes Terraform remove its rulesets and allow all actions in it again. The API-only settings stay on.

## Daily check

`.github/workflows/drift.yml` runs every day once you set it up:

1. Create an [environment](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments) named `drift-check` that only the `main` branch can use, with no required reviewers.
2. Create a second token with **read** on Administration, Actions, Contents, Pull requests and Webhooks. Add it to that environment as `DRIFT_READ_TOKEN`.
3. Add a repository variable `DRIFT_CHECK_ENABLED` with the value `true`.

The run fails when something differs, and GitHub emails you. Its log says only that something is wrong, because the log is public. Run `make check` for details.

Limits to know about:

- GitHub hides ruleset bypass lists and Actions policies from read-only tokens. Run `make check` with the admin token about once a week to cover them.
- GitHub [turns off scheduled workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule) in public repositories after 60 days without activity. Dependabot's pull requests may not count, so check now and then that it still runs.
- The run fails when the token expires.

## What this cannot stop

- **A stolen token with admin rights** can switch these settings off. The check would tell you afterwards.
- **A stolen token with write access** can open a pull request and merge it once checks pass, because no approval is required.
- **Account takeover.** Use passkeys on GitHub, npm and PyPI, and review your tokens, SSH keys and apps.
- **A dependency that has just been poisoned.** Use a Dependabot cooldown and block install scripts.

## Tests

`make test` runs the real Terraform provider and the script against a fake GitHub on your machine. It needs no token and touches no real repository.
