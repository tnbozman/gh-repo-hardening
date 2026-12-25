#!/usr/bin/env python3
"""Set the GitHub settings Terraform cannot, and check that every setting still holds.

Uses only the standard library, so running it with an admin token adds no dependencies.

Commands:
  validate   Check config/repos.json. Needs no token.
  preflight  Report workflows that hardening would stop. Read-only.
  apply      Set the API-only settings. --dry-run shows what would change.
  check      Compare live settings with the config, including those Terraform sets. Read-only.

Exit codes: 0 all good, 1 could not finish, 2 differences found.
"""

import argparse
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

DEFAULT_CONFIG = Path(__file__).resolve().parent.parent / "config" / "repos.json"
POLICY_NAME = "hardening"
GITHUB_ACTIONS_APP_ID = 15368

APPROVED_KEYS = {"collaborators", "deploy_keys", "webhooks", "runners", "autorun_files"}
SETTING_TYPES = {
    "required_approvals": int,
    "required_checks": list,
    "floating_tags": list,
    "allowed_action_patterns": list,
    "sha_pinning": bool,
    "allowed_events": list,
    "require_lockfile": bool,
    "codeql_default_setup": bool,
    "release_environment": (dict, type(None)),
    "approved": dict,
}

# Files that AI coding tools and editors run or load on their own when a repo is opened.
AUTORUN_FILE = re.compile(
    r"""(^|/)(
        \.claude/(settings(\.local)?\.json|hooks/.+)
      | \.gemini/(settings\.json|hooks/.+|extensions/.+)
      | \.cursor/(hooks\.json|mcp\.json|hooks/.+)
      | \.vscode/(tasks|settings|launch|mcp)\.json
      | \.github/hooks/.+
      | \.devcontainer/.+
      | \.devcontainer\.json
      | \.mcp\.json
    )$""",
    re.VERBOSE,
)
WORKFLOW_FILE = re.compile(r"^\.github/workflows/[^/]+\.ya?ml$")
USES_LINE = re.compile(r"^\s*(?:-\s*)?[\"']?uses[\"']?\s*:\s*[\"']?([^\s\"'#]+)", re.MULTILINE)
EVENTS = set(
    """
    branch_protection_rule check_run check_suite create delete deployment deployment_status
    discussion discussion_comment fork gollum issue_comment issues label merge_group milestone
    page_build public pull_request pull_request_review pull_request_review_comment
    pull_request_target push registry_package release repository_dispatch schedule status watch
    workflow_call workflow_dispatch workflow_run
    """.split()
)
# The compare API lists at most this many files.
COMPARE_FILE_LIMIT = 300


class ConfigError(Exception):
    pass


class ApiError(Exception):
    def __init__(self, status, method, path, message):
        super().__init__(f"{method} {path} returned {status}: {message}")
        self.status = status


@dataclass
class Finding:
    repo: str
    control: str
    detail: str
    # Set when the token could not see the setting, so its state is unknown.
    hidden: bool = False
    # Set when GitHub always hides this from a read-only token.
    expected_hidden: bool = False


class GitHub:
    def __init__(self, token, base_url):
        self.token = token
        self.base_url = base_url.rstrip("/")

    def request(self, method, path, body=None):
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "gh-repo-hardening",
            "Authorization": f"Bearer {self.token}",
        }
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            self.base_url + path, data=data, method=method, headers=headers
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                raw = response.read()
        except urllib.error.HTTPError as error:
            raw = error.read()
            try:
                message = json.loads(raw).get("message", "")
            except (ValueError, AttributeError):
                message = raw[:200].decode(errors="replace")
            raise ApiError(error.code, method, path, message) from None
        except (urllib.error.URLError, TimeoutError) as error:
            raise ApiError(0, method, path, str(error)) from None
        return json.loads(raw) if raw else None

    def get(self, path):
        return self.request("GET", path)

    def get_all(self, path, key=None):
        """Every page of a list. `key` names the list inside an object response."""
        items = []
        page = 1
        separator = "&" if "?" in path else "?"
        while True:
            response = self.get(f"{path}{separator}per_page=100&page={page}")
            batch = response[key] if key else response
            items += batch
            if len(batch) < 100:
                return items
            page += 1

    def is_on(self, path):
        """For endpoints that answer 204 when a setting is on and 404 when it is off."""
        try:
            self.get(path)
        except ApiError as error:
            if error.status == 404:
                return False
            raise
        return True


# --- config ---------------------------------------------------------------------------


def load_config(path):
    try:
        config = json.loads(Path(path).read_text())
    except (OSError, ValueError) as error:
        raise ConfigError(f"cannot read {path}: {error}") from None

    problems = []
    if not isinstance(config.get("owner"), str) or not config["owner"]:
        problems.append("owner must be a GitHub login")
    defaults = config.get("defaults", {})
    missing = SETTING_TYPES.keys() - defaults.keys()
    if missing:
        problems.append(f"defaults is missing: {', '.join(sorted(missing))}")
    problems += setting_problems("defaults", defaults)
    for name, repo in config.get("repos", {}).items():
        if not isinstance(repo.get("enabled"), bool):
            problems.append(f"{name}: enabled must be true or false")
        problems += setting_problems(name, {k: v for k, v in repo.items() if k != "enabled"})
    if not config.get("repos"):
        problems.append("repos is empty")
    if problems:
        raise ConfigError("\n".join(problems))
    return config


def setting_problems(where, settings):
    problems = []
    for key, value in settings.items():
        expected = SETTING_TYPES.get(key)
        if expected is None:
            problems.append(f"{where}: unknown setting {key!r}")
        elif not isinstance(value, expected) or (expected is int and isinstance(value, bool)):
            problems.append(f"{where}: {key} has the wrong type")
        elif key == "approved" and value.keys() != APPROVED_KEYS:
            problems.append(f"{where}: approved needs exactly {', '.join(sorted(APPROVED_KEYS))}")
        elif key == "allowed_events" and set(value) - EVENTS:
            problems.append(f"{where}: unknown events {', '.join(sorted(set(value) - EVENTS))}")
        elif key == "release_environment" and value is not None:
            if value.keys() != {"name", "reviewer_ids", "tag_pattern"} or not value["reviewer_ids"]:
                problems.append(
                    f"{where}: release_environment needs name, reviewer_ids and tag_pattern"
                )
    return problems


def enabled_repos(config, only=None):
    repos = {
        name: {**config["defaults"], **repo}
        for name, repo in config["repos"].items()
        if repo["enabled"]
    }
    if only:
        if only not in repos:
            raise ConfigError(f"{only} is not an enabled repo in the config")
        repos = {only: repos[only]}
    return repos


# --- settings that only the API can set -------------------------------------------------


def wanted_policy(settings):
    rules = [
        {
            "type": "restrict_action_events",
            "parameters": {"allowed_events": sorted(settings["allowed_events"])},
        }
    ]
    if settings["require_lockfile"]:
        rules.append({"type": "require_lockfile"})
    return {
        "name": POLICY_NAME,
        "enforcement": "active",
        "conditions": {"workflow_path": {"include": ["~ALL"], "exclude": []}},
        "rules": rules,
    }


def policy_matches(policy, wanted):
    if policy["enforcement"] != wanted["enforcement"]:
        return False
    # GitHub may leave the condition out when a policy covers every workflow.
    path = (policy.get("conditions") or {}).get("workflow_path")
    if path and (path.get("exclude") or path.get("include") not in ([], ["~ALL"])):
        return False

    def normalise(rules):
        return {
            rule["type"]: sorted(rule.get("parameters", {}).get("allowed_events", []))
            for rule in rules
        }

    return normalise(policy.get("rules", [])) == normalise(wanted["rules"])


def list_policies(api, root):
    return api.get_all(f"{root}/actions/policies", key="policies")


def get_policy(api, root):
    """The managed policy in full, or None."""
    for policy in list_policies(api, root):
        if policy["name"] == POLICY_NAME:
            return api.get(f"{root}/actions/policies/{policy['id']}")
    return None


def secret_scanning_ok(api, root, settings):
    current = api.get(root).get("security_and_analysis") or {}
    return all(
        current.get(key, {}).get("status") == "enabled"
        for key in ("secret_scanning", "secret_scanning_push_protection")
    )


def set_secret_scanning(api, root, settings):
    api.request(
        "PATCH",
        root,
        {
            "security_and_analysis": {
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "enabled"},
            }
        },
    )


def flag_ok(path):
    def ok(api, root, settings):
        try:
            return api.get(root + path)["enabled"]
        except ApiError as error:
            if error.status == 404:
                return False
            raise

    return ok


def set_flag(path):
    return lambda api, root, settings: api.request("PUT", root + path)


FORK_APPROVAL = "/actions/permissions/fork-pr-contributor-approval"


def fork_approval_ok(api, root, settings):
    return api.get(root + FORK_APPROVAL)["approval_policy"] == "all_external_contributors"


def set_fork_approval(api, root, settings):
    api.request("PUT", root + FORK_APPROVAL, {"approval_policy": "all_external_contributors"})


def policy_ok(api, root, settings):
    policy = get_policy(api, root)
    return policy is not None and policy_matches(policy, wanted_policy(settings))


def set_policy(api, root, settings):
    policy = get_policy(api, root)
    if policy:
        api.request("PUT", f"{root}/actions/policies/{policy['id']}", wanted_policy(settings))
    else:
        api.request("POST", f"{root}/actions/policies", wanted_policy(settings))


def codeql_ok(api, root, settings):
    if not settings["codeql_default_setup"]:
        return True
    return api.get(f"{root}/code-scanning/default-setup")["state"] == "configured"


def set_codeql(api, root, settings):
    api.request("PATCH", f"{root}/code-scanning/default-setup", {"state": "configured"})


ACTIONS_POLICY = "Actions policy"

API_SETTINGS = [
    ("secret scanning and push protection", secret_scanning_ok, set_secret_scanning),
    ("immutable releases", flag_ok("/immutable-releases"), set_flag("/immutable-releases")),
    (
        "private vulnerability reporting",
        flag_ok("/private-vulnerability-reporting"),
        set_flag("/private-vulnerability-reporting"),
    ),
    ("approval for outside contributors' workflows", fork_approval_ok, set_fork_approval),
    (ACTIONS_POLICY, policy_ok, set_policy),
    # Last, because it starts a workflow run.
    ("CodeQL default setup", codeql_ok, set_codeql),
]


def apply(api, config, repos, dry_run):
    failed = False
    for name, settings in repos.items():
        root = f"/repos/{config['owner']}/{name}"
        for control, is_ok, set_it in API_SETTINGS:
            try:
                if is_ok(api, root, settings):
                    print(f"ok      {name}: {control}")
                elif dry_run:
                    print(f"change  {name}: {control}")
                else:
                    set_it(api, root, settings)
                    print(f"set     {name}: {control}")
            except ApiError as error:
                failed = True
                print(f"FAILED  {name}: {control}: {error}")
    return 1 if failed else 0


# --- checks -----------------------------------------------------------------------------


def check_api_settings(api, root, settings):
    for control, is_ok, _ in API_SETTINGS:
        yield control, lambda is_ok=is_ok: (
            [] if is_ok(api, root, settings) else ["not set as configured"]
        )


def check_actions_permissions(api, root, settings):
    current = api.get(f"{root}/actions/permissions")
    if not current["enabled"]:
        return ["Actions is off, so its rules cannot be checked"]
    problems = []
    if current.get("allowed_actions") != "selected":
        problems.append(f"allowed actions is {current.get('allowed_actions')!r}, not 'selected'")
    else:
        selected = api.get(f"{root}/actions/permissions/selected-actions")
        if selected.get("verified_allowed"):
            problems.append("actions from every verified creator are allowed")
        extra = set(selected.get("patterns_allowed") or []) - set(
            settings["allowed_action_patterns"]
        )
        if extra:
            problems.append(f"unapproved action patterns: {', '.join(sorted(extra))}")
    if settings["sha_pinning"] and not current.get("sha_pinning_required"):
        problems.append("actions do not have to be pinned to a commit SHA")
    return problems


def check_workflow_token(api, root, settings):
    current = api.get(f"{root}/actions/permissions/workflow")
    problems = []
    if current["default_workflow_permissions"] != "read":
        problems.append("the default workflow token can write")
    if current["can_approve_pull_request_reviews"]:
        problems.append("workflows can approve pull requests")
    return problems


def check_dependabot(api, root, settings):
    problems = []
    if not api.is_on(f"{root}/vulnerability-alerts"):
        problems.append("alerts are off")
    try:
        fixes = api.get(f"{root}/automated-security-fixes")
    except ApiError as error:
        if error.status != 404:
            raise
        fixes = {"enabled": False}
    if not fixes["enabled"]:
        problems.append("security updates are off")
    elif fixes.get("paused"):
        problems.append("security updates are paused")
    return problems


def wanted_rulesets(settings):
    branch_rules = {
        "deletion": {},
        "non_fast_forward": {},
        "pull_request": {"required_approving_review_count": settings["required_approvals"]},
    }
    if settings["required_checks"]:
        branch_rules["required_status_checks"] = {
            "strict_required_status_checks_policy": True,
            "required_status_checks": settings["required_checks"],
        }
    return [
        ("hardening: default branch", "branch", ["~DEFAULT_BRANCH"], [], branch_rules),
        (
            "hardening: tags",
            "tag",
            ["~ALL"],
            [f"refs/tags/{tag}" for tag in settings["floating_tags"]],
            {"update": {}, "deletion": {}, "non_fast_forward": {}},
        ),
    ]


def ruleset_problems(ruleset, target, include, exclude, rules):
    problems = []
    if ruleset["enforcement"] != "active":
        problems.append(f"enforcement is {ruleset['enforcement']}")
    if ruleset["target"] != target:
        problems.append(f"targets {ruleset['target']}, not {target}")
    refs = (ruleset.get("conditions") or {}).get("ref_name") or {}
    if set(refs.get("include", [])) != set(include) or set(refs.get("exclude", [])) != set(exclude):
        problems.append("covers different branches or tags")
    current = {rule["type"]: rule.get("parameters") or {} for rule in ruleset.get("rules", [])}
    for rule, parameters in rules.items():
        if rule not in current:
            problems.append(f"rule {rule} is missing")
            continue
        for key, wanted in parameters.items():
            actual = current[rule].get(key)
            if key == "required_status_checks":
                trusted = {
                    check["context"]
                    for check in actual or []
                    if check.get("integration_id") == GITHUB_ACTIONS_APP_ID
                }
                missing = set(wanted) - trusted
                if missing:
                    problems.append(f"checks not required: {', '.join(sorted(missing))}")
            elif key == "required_approving_review_count":
                if (actual or 0) < wanted:
                    problems.append(f"requires {actual or 0} approvals, not {wanted}")
            elif actual != wanted:
                problems.append(f"{rule}: {key} is {actual}")
    return problems


def check_rulesets(api, repo, root, settings):
    try:
        ids = {
            ruleset["name"]: ruleset["id"]
            for ruleset in api.get_all(f"{root}/rulesets?includes_parents=false")
        }
    except ApiError as error:
        yield Finding(repo, "rulesets", str(error), hidden=True)
        return
    for name, target, include, exclude, rules in wanted_rulesets(settings):
        control = f"ruleset '{name}'"
        if name not in ids:
            yield Finding(repo, control, "missing")
            continue
        try:
            ruleset = api.get(f"{root}/rulesets/{ids[name]}")
        except ApiError as error:
            yield Finding(repo, control, str(error), hidden=True)
            continue
        for problem in ruleset_problems(ruleset, target, include, exclude, rules):
            yield Finding(repo, control, problem)
        if "bypass_actors" not in ruleset:
            yield Finding(
                repo, control, "this token cannot see who may bypass it", True, expected_hidden=True
            )
        elif ruleset["bypass_actors"]:
            yield Finding(repo, control, f"bypass allowed for {ruleset['bypass_actors']}")


def check_release_environment(api, root, settings):
    wanted = settings["release_environment"]
    if not wanted:
        return []
    path = f"{root}/environments/{urllib.parse.quote(wanted['name'], safe='')}"
    try:
        environment = api.get(path)
    except ApiError as error:
        if error.status == 404:
            return ["missing"]
        raise
    problems = []
    reviewers = {
        reviewer["reviewer"]["id"]
        for rule in environment.get("protection_rules", [])
        if rule["type"] == "required_reviewers"
        for reviewer in rule["reviewers"]
    }
    if reviewers != set(wanted["reviewer_ids"]):
        problems.append("the required reviewers differ")
    if environment.get("can_admins_bypass"):
        problems.append("admins can skip the review")
    if not (environment.get("deployment_branch_policy") or {}).get("custom_branch_policies"):
        problems.append("any branch or tag can deploy")
    else:
        policies = api.get_all(f"{path}/deployment-branch-policies", key="branch_policies")
        refs = {(policy.get("type", "branch"), policy["name"]) for policy in policies}
        if refs != {("tag", wanted["tag_pattern"])}:
            problems.append("the branches or tags that can deploy differ")
    return problems


def check_actions_policies_known(api, root, settings):
    extra = [policy["name"] for policy in list_policies(api, root) if policy["name"] != POLICY_NAME]
    return [f"unexpected policy {name!r}" for name in extra]


def unapproved(kind, items, approved):
    return [f"unapproved {kind}: {label}" for key, label in items if key not in approved]


def check_collaborators(api, root, settings, owner):
    items = [
        (user["login"].lower(), f"{user['login']} ({user.get('role_name', 'unknown role')})")
        for user in api.get_all(f"{root}/collaborators")
    ]
    approved = {login.lower() for login in settings["approved"]["collaborators"]} | {owner.lower()}
    return unapproved("collaborator", items, approved)


def check_deploy_keys(api, root, settings):
    items = [
        (key["id"], f"{key['id']} {key['title']!r}{'' if key['read_only'] else ', can write'}")
        for key in api.get_all(f"{root}/keys")
    ]
    return unapproved("deploy key", items, settings["approved"]["deploy_keys"])


def check_webhooks(api, root, settings):
    # Only the host is shown, because a webhook URL can contain a secret.
    items = [
        (hook["id"], f"{hook['id']} to {urllib.parse.urlsplit(hook['config'].get('url', '')).hostname}")
        for hook in api.get_all(f"{root}/hooks")
    ]
    return unapproved("webhook", items, settings["approved"]["webhooks"])


def check_runners(api, root, settings):
    items = [
        (runner["id"], f"{runner['id']} {runner['name']!r}")
        for runner in api.get_all(f"{root}/actions/runners", key="runners")
    ]
    return unapproved("self-hosted runner", items, settings["approved"]["runners"])


def quote_ref(ref):
    return urllib.parse.quote(ref, safe="")


def tree_files(api, root, sha):
    """Path to blob SHA for every file at a commit, and whether the list is complete."""
    tree = api.get(f"{root}/git/trees/{sha}?recursive=1")
    files = {item["path"]: item["sha"] for item in tree["tree"] if item["type"] in ("blob", "commit")}
    return files, not tree.get("truncated")


def branch_changes(api, root, default, branch):
    """Paths a branch changed since it left the default branch, or None if unknown."""
    try:
        diff = api.get(f"{root}/compare/{quote_ref(default)}...{quote_ref(branch)}")
    except ApiError as error:
        if error.status == 404:  # No shared history.
            return None
        raise
    files = diff.get("files") or []
    return None if len(files) >= COMPARE_FILE_LIMIT else {item["filename"] for item in files}


def check_planted_files(api, root, settings):
    """Look on every branch for unapproved auto-run files, and for workflow changes
    sitting on a branch that has no open pull request."""
    branches = {
        branch["name"]: branch["commit"]["sha"] for branch in api.get_all(f"{root}/branches")
    }
    if not branches:
        return []
    repo = api.get(root)
    default = repo["default_branch"]
    in_review = {
        pull["head"]["ref"]
        for pull in api.get_all(f"{root}/pulls?state=open")
        if (pull["head"]["repo"] or {}).get("full_name") == repo["full_name"]
    }
    problems = []
    seen = set()
    default_files, _ = tree_files(api, root, branches[default])
    for branch, sha in sorted(branches.items(), key=lambda item: item[0] != default):
        files, complete = tree_files(api, root, sha)
        if not complete:
            problems.append(f"{branch} has too many files to list, so it was not fully checked")
        for path, blob in files.items():
            if not AUTORUN_FILE.search(path) or (path, blob) in seen:
                continue
            seen.add((path, blob))
            if settings["approved"]["autorun_files"].get(path) != blob:
                problems.append(f'unapproved auto-run file on {branch}: "{path}": "{blob}"')
        if branch == default or branch in in_review:
            continue
        workflows = {
            path
            for path, blob in files.items()
            if WORKFLOW_FILE.match(path) and default_files.get(path) != blob
        }
        if workflows:
            changed = branch_changes(api, root, default, branch)
            if changed is not None:
                workflows &= changed
        for path in sorted(workflows):
            problems.append(f"workflow changed on {branch} with no open pull request: {path}")
    return problems


def check_repo(api, owner, name, settings):
    root = f"/repos/{owner}/{name}"
    checks = [
        *check_api_settings(api, root, settings),
        (ACTIONS_POLICY, lambda: check_actions_policies_known(api, root, settings)),
        ("allowed actions", lambda: check_actions_permissions(api, root, settings)),
        ("workflow token", lambda: check_workflow_token(api, root, settings)),
        ("Dependabot", lambda: check_dependabot(api, root, settings)),
        ("release environment", lambda: check_release_environment(api, root, settings)),
        ("collaborators", lambda: check_collaborators(api, root, settings, owner)),
        ("deploy keys", lambda: check_deploy_keys(api, root, settings)),
        ("webhooks", lambda: check_webhooks(api, root, settings)),
        ("self-hosted runners", lambda: check_runners(api, root, settings)),
        ("planted files", lambda: check_planted_files(api, root, settings)),
    ]
    yield from check_rulesets(api, name, root, settings)
    for control, run in checks:
        try:
            for problem in run():
                yield Finding(name, control, problem)
        except ApiError as error:
            # Reading Actions policies needs a token that can also change them.
            expected = control == ACTIONS_POLICY and error.status in (403, 404)
            yield Finding(name, control, str(error), hidden=True, expected_hidden=expected)


def check_coverage(api, config):
    """Public repos that nobody has added to the config."""
    listed = {name.lower() for name in config["repos"]}
    for repo in api.get_all(f"/users/{config['owner']}/repos?type=owner"):
        skipped = repo["private"] or repo["fork"] or repo["archived"]
        if not skipped and repo["name"].lower() not in listed:
            yield Finding(repo["name"], "coverage", "public repo is not in config/repos.json")


def check(api, config, repos, read_only_token, quiet, whole_account):
    findings = []
    for name, settings in repos.items():
        findings += check_repo(api, config["owner"], name, settings)
    if whole_account:
        try:
            findings += check_coverage(api, config)
        except ApiError as error:
            findings.append(Finding(config["owner"], "coverage", str(error), hidden=True))

    tolerated = [f for f in findings if read_only_token and f.expected_hidden]
    failures = [f for f in findings if f not in tolerated]
    if quiet:
        print("Settings differ from the config, or could not be read." if failures else "OK")
        if failures:
            print("Run `make check` on your own machine for details.")
    else:
        for finding in failures:
            print(f"{'UNKNOWN' if finding.hidden else 'DRIFT  '} {finding.repo}: "
                  f"{finding.control}: {finding.detail}")
        for finding in tolerated:
            print(f"skipped {finding.repo}: {finding.control}: needs a token that can write")
        off = [name for name, repo in config["repos"].items() if not repo["enabled"]]
        if whole_account and off:
            print(f"note: {len(off)} listed repos are not hardened yet: {', '.join(off)}")
        print(f"{len(failures)} problems in {len(repos)} repos")
    return 2 if failures else 0


# --- preflight --------------------------------------------------------------------------


def action_problem(uses, owner, settings):
    """Why hardening would stop this `uses:` value, or None."""
    if uses.startswith("./"):
        return None
    if uses.startswith("docker://"):
        pinned = "@sha256:" in uses
        return None if pinned or not settings["sha_pinning"] else "is not pinned to a digest"
    action, _, ref = uses.partition("@")
    action_owner = action.split("/")[0].lower()
    if settings["sha_pinning"] and not re.fullmatch(r"[0-9a-f]{40}", ref):
        return "is not pinned to a full commit SHA"
    if action_owner in ("actions", "github", owner.lower()):
        return None
    for pattern in settings["allowed_action_patterns"]:
        regex = re.escape(pattern).replace(r"\*", ".*")
        if re.fullmatch(regex, uses, re.IGNORECASE):
            return None
    return "is not in allowed_action_patterns"


def blocked_events(text, settings):
    """Events in a workflow's `on:` block that the policy would block. A text match, so
    it can be fooled by unusual formatting."""
    match = re.search(
        r"^[\"']?on[\"']?\s*:(.*(?:\n(?:[ \t]+.*|[ \t]*|-.*|#.*))*)", text, re.MULTILINE
    )
    block = re.sub(r"#.*", "", match.group(1)) if match else ""
    found = set()
    inline = block.split("\n", 1)[0].strip()
    if inline:
        found = set(re.findall(r"[a-z_]+", inline))
    else:
        keys = re.findall(r"^([ \t]*)(?:-[ \t]*)?[\"']?([a-z_]+)[\"']?[ \t]*(?::|$)", block, re.MULTILINE)
        if keys:
            shallowest = min(len(indent) for indent, _ in keys)
            found = {key for indent, key in keys if len(indent) == shallowest}
    return sorted((found & EVENTS) - set(settings["allowed_events"]))


def preflight(api, config, repos):
    total = 0
    for name, settings in repos.items():
        root = f"/repos/{config['owner']}/{name}"
        default = api.get(root)["default_branch"]
        try:
            head = api.get(f"{root}/branches/{quote_ref(default)}")["commit"]["sha"]
        except ApiError as error:
            if error.status != 404:
                raise
            print(f"{name}: empty repo")
            continue
        files, _ = tree_files(api, root, head)
        problems = []
        for path, blob in files.items():
            if not WORKFLOW_FILE.match(path):
                continue
            text = base64.b64decode(api.get(f"{root}/git/blobs/{blob}")["content"]).decode(errors="replace")
            for uses in USES_LINE.findall(text):
                problem = action_problem(uses, config["owner"], settings)
                if problem:
                    problems.append(f"{path}: {uses} {problem}")
            for event in blocked_events(text, settings):
                problems.append(f"{path}: event {event} is not in allowed_events")
        total += len(problems)
        print(f"{name}: {len(problems)} workflow problems" if problems else f"{name}: ready")
        for problem in problems:
            print(f"  {problem}")
    return 2 if total else 0


# --- command line -----------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("validate")
    for command in ("preflight", "apply", "check"):
        sub = commands.add_parser(command)
        sub.add_argument("--repo", help="only this repo")
        if command == "preflight":
            sub.add_argument("--all", action="store_true", help="include repos not enabled yet")
        if command == "apply":
            sub.add_argument("--dry-run", action="store_true")
        if command == "check":
            sub.add_argument(
                "--read-only-token",
                action="store_true",
                help="accept that ruleset bypass lists and Actions policies cannot be read",
            )
            sub.add_argument("--quiet", action="store_true", help="print no details, for public logs")
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
        if args.command == "validate":
            print("config is valid")
            return 0
        if args.command == "preflight" and (args.all or args.repo):
            config["repos"] = {name: {**r, "enabled": True} for name, r in config["repos"].items()}
        repos = enabled_repos(config, args.repo)
        token = os.environ.get("GITHUB_TOKEN")
        if not token:
            raise ConfigError("set GITHUB_TOKEN")
        api = GitHub(token, os.environ.get("GITHUB_API_URL", "https://api.github.com"))
        if args.command == "preflight":
            return preflight(api, config, repos)
        if args.command == "apply":
            return apply(api, config, repos, args.dry_run)
        return check(api, config, repos, args.read_only_token, args.quiet, not args.repo)
    except (ConfigError, ApiError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
