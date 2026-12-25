import contextlib
import copy
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))

import harden
from fake_github import FakeGitHub, blob_sha

DEFAULTS = json.loads((ROOT / "config" / "repos.json").read_text())["defaults"]
SHA = "a" * 40


def fixture_config():
    return {
        "owner": "someone",
        "defaults": copy.deepcopy(DEFAULTS),
        "repos": {
            "library": {
                "enabled": True,
                "required_checks": ["test"],
                "floating_tags": ["v1"],
                "allowed_action_patterns": ["hashicorp/setup-terraform@*"],
                "release_environment": {
                    "name": "release",
                    "reviewer_ids": [1],
                    "tag_pattern": "v*",
                },
            },
            "plain": {"enabled": True},
            "later": {"enabled": False},
        },
    }


class Base(unittest.TestCase):
    def setUp(self):
        self.fake = FakeGitHub("someone", ["library", "plain", "later"])
        self.addCleanup(self.fake.close)
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.config = fixture_config()

    def run_harden(self, *args):
        path = self.dir / "repos.json"
        path.write_text(json.dumps(self.config))
        out = io.StringIO()
        environment = {"GITHUB_TOKEN": "fake", "GITHUB_API_URL": self.fake.url}
        with (
            unittest.mock.patch.dict(os.environ, environment),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(out),
        ):
            code = harden.main(["--config", str(path), *args])
        return code, out.getvalue()


class ConfigTest(Base):
    def test_typos_are_rejected(self):
        self.config["repos"]["plain"]["sha_pining"] = False
        code, out = self.run_harden("validate")
        self.assertEqual(code, 1)
        self.assertIn("unknown setting 'sha_pining'", out)

    def test_wrong_types_are_rejected(self):
        self.config["repos"]["plain"]["sha_pinning"] = "false"
        self.assertEqual(self.run_harden("validate")[0], 1)


class PreflightTest(Base):
    def test_reports_what_would_break(self):
        self.fake.repos["plain"]["branches"]["main"][".github/workflows/ci.yml"] = f"""\
on:
  pull_request_target:
    types: [opened]
  push:
jobs:
  a:
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@{SHA} # v4
      - uses: other/action@{SHA}
      - uses: ./local
"""
        code, out = self.run_harden("preflight", "--repo", "plain")
        self.assertEqual(code, 2)
        self.assertIn("plain: 3 workflow problems", out)
        self.assertIn("actions/checkout@v4 is not pinned", out)
        self.assertIn(f"other/action@{SHA} is not in allowed_action_patterns", out)
        self.assertIn("event pull_request_target is not", out)

    def test_reads_every_form_of_on(self):
        for text in (
            "on: pull_request_target",
            "on: [push, pull_request_target]",
            "on:\n  - push\n  - pull_request_target\njobs:",
            '"on":\n  # why\n  pull_request_target:\n    branches: [main]\njobs:',
        ):
            with self.subTest(text):
                self.assertEqual(harden.blocked_events(text, DEFAULTS), ["pull_request_target"])
        self.assertEqual(harden.blocked_events("on:\n  push:\njobs:\n  issues:\n", DEFAULTS), [])

    def test_this_repos_workflows_are_ready(self):
        config = json.loads((ROOT / "config" / "repos.json").read_text())
        settings = harden.enabled_repos(config)["gh-repo-hardening"]
        for path in (ROOT / ".github" / "workflows").iterdir():
            text = path.read_text()
            self.assertEqual(harden.blocked_events(text, settings), [])
            for uses in harden.USES_LINE.findall(text):
                self.assertIsNone(harden.action_problem(uses, config["owner"], settings), uses)


@unittest.skipUnless(shutil.which("terraform"), "terraform is not installed")
class EndToEndTest(Base):
    """Runs the real Terraform provider and script against the fake GitHub."""

    @classmethod
    def setUpClass(cls):
        cls.terraform_dir = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.terraform_dir)
        for path in [*(ROOT / "terraform").glob("*.tf"), ROOT / "terraform/.terraform.lock.hcl"]:
            shutil.copy(path, cls.terraform_dir)
        subprocess.run(
            ["terraform", "init", "-input=false", "-lockfile=readonly"],
            cwd=cls.terraform_dir, check=True, capture_output=True,
        )

    def terraform(self, *args):
        return subprocess.run(
            [
                "terraform", *args, "-input=false", "-no-color",
                f"-state={self.dir / 'terraform.tfstate'}",
                f"-var=config_file={self.dir / 'repos.json'}",
                f"-var=github_base_url={self.fake.url}/",
            ],
            cwd=self.terraform_dir, capture_output=True, text=True,
            env={**os.environ, "GITHUB_TOKEN": "fake"},
        )

    def harden_everything(self):
        self.run_harden("validate")  # Writes the config file.
        result = self.terraform("apply", "-auto-approve")
        self.assertEqual(result.returncode, 0, result.stderr)
        code, out = self.run_harden("apply")
        self.assertEqual(code, 0, out)

    def test_hardens_then_detects_drift(self):
        self.assertEqual(self.run_harden("check")[0], 2)
        self.run_harden("apply", "--dry-run")
        self.assertEqual(self.fake.writes, [])

        self.harden_everything()
        code, out = self.run_harden("check")
        self.assertEqual(code, 0, out)
        self.assertIn("1 listed repos are not hardened yet: later", out)
        self.assertFalse([write for write in self.fake.writes if "later" in write])

        plan = self.terraform("plan", "-detailed-exitcode")
        self.assertEqual(plan.returncode, 0, plan.stdout + plan.stderr)
        self.fake.writes.clear()
        self.assertEqual(self.run_harden("apply")[0], 0)
        self.assertEqual(self.fake.writes, [], "a second apply must change nothing")

        self.check_read_only_token()
        self.check_each_drift()

    def check_read_only_token(self):
        self.fake.read_only = True
        code, out = self.run_harden("check", "--read-only-token")
        self.assertEqual(code, 0, out)
        self.assertIn("skipped plain: Actions policy", out)
        self.assertEqual(self.run_harden("check")[0], 2, "hidden settings must not pass silently")
        self.fake.repos["plain"]["runners"].append({"id": 5, "name": "SHA1HULUD"})
        code, out = self.run_harden("check", "--read-only-token", "--quiet")
        self.assertEqual(code, 2)
        self.assertNotIn("plain", out)
        self.fake.repos["plain"]["runners"].clear()
        self.fake.read_only = False

    def check_each_drift(self):
        def ruleset(repo, name):
            return next(r for r in repo["rulesets"].values() if r["name"] == name)

        def rule(repo, kind):
            rules = ruleset(repo, "hardening: default branch")["rules"]
            return next(r for r in rules if r["type"] == kind)

        def drop_rule(repo):
            tags = ruleset(repo, "hardening: tags")
            tags["rules"] = [r for r in tags["rules"] if r["type"] != "update"]

        def widen_policy(repo):
            policy = next(iter(repo["policies"].values()))
            policy["rules"][0]["parameters"]["allowed_events"].append("pull_request_target")

        def plant(repo):
            repo["branches"]["old"] = {".claude/settings.json": "{}"}
            repo["changed"]["old"] = [".claude/settings.json"]

        def change_workflow(repo):
            repo["branches"]["old"] = {".github/workflows/x.yml": "on: push"}
            repo["changed"]["old"] = [".github/workflows/x.yml"]

        cases = {
            "bypass allowed": lambda r: ruleset(r, "hardening: tags").update(
                bypass_actors=[{"actor_id": 5, "actor_type": "RepositoryRole"}]
            ),
            "enforcement is disabled": lambda r: ruleset(r, "hardening: tags").update(
                enforcement="disabled"
            ),
            "rule update is missing": drop_rule,
            "checks not required: test": lambda r: rule(r, "required_status_checks")[
                "parameters"
            ].update(required_status_checks=[{"context": "test"}]),
            "covers different branches or tags": lambda r: ruleset(r, "hardening: tags")[
                "conditions"
            ]["ref_name"].update(exclude=["refs/tags/*"]),
            "Actions policy: not set": widen_policy,
            "allowed actions is 'all'": lambda r: r["permissions"].update(allowed_actions="all"),
            "unapproved action patterns: evil/*": lambda r: r["selected"][
                "patterns_allowed"
            ].append("evil/*"),
            "pinned to a commit SHA": lambda r: r["permissions"].update(sha_pinning_required=False),
            "default workflow token can write": lambda r: r["workflow"].update(
                default_workflow_permissions="write"
            ),
            "immutable releases": lambda r: r["flags"].update({"immutable-releases": False}),
            "alerts are off": lambda r: r["flags"].update({"vulnerability-alerts": False}),
            "secret scanning": lambda r: r["meta"]["security_and_analysis"].update(
                secret_scanning={"status": "disabled"}
            ),
            "admins can skip the review": lambda r: r["environments"]["release"].update(
                can_admins_bypass=True
            ),
            "unapproved deploy key: 7 'x', can write": lambda r: r["keys"].append(
                {"id": 7, "title": "x", "read_only": False}
            ),
            "unapproved webhook: 8 to evil.example": lambda r: r["hooks"].append(
                {"id": 8, "config": {"url": "https://evil.example/secret"}}
            ),
            "unapproved self-hosted runner": lambda r: r["runners"].append({"id": 9, "name": "x"}),
            "unapproved collaborator: mallory": lambda r: r["collaborators"].append(
                {"login": "mallory", "role_name": "write"}
            ),
            "unapproved auto-run file on old": plant,
            "workflow changed on old": change_workflow,
        }
        healthy = copy.deepcopy(self.fake.repos["library"])
        for message, break_it in cases.items():
            with self.subTest(message):
                self.fake.repos["library"] = copy.deepcopy(healthy)
                break_it(self.fake.repos["library"])
                code, out = self.run_harden("check")
                self.assertEqual(code, 2, out)
                self.assertIn(message, out)
                self.assertIn("1 problems in 2 repos", out)
        self.fake.repos["library"] = healthy


class PlantedFilesTest(Base):
    def problems(self, **approved):
        settings = {**DEFAULTS, "approved": {**DEFAULTS["approved"], **approved}}
        api = harden.GitHub("fake", self.fake.url)
        return harden.check_planted_files(api, "/repos/someone/plain", settings)

    def test_approval_is_tied_to_the_contents(self):
        path = ".vscode/tasks.json"
        self.fake.repos["plain"]["branches"]["main"][path] = "good"
        self.assertEqual(len(self.problems()), 1)
        self.assertEqual(self.problems(autorun_files={path: blob_sha("good")}), [])
        self.fake.repos["plain"]["branches"]["main"][path] = "bad"
        self.assertEqual(len(self.problems(autorun_files={path: blob_sha("good")})), 1)

    def test_workflow_noise_is_left_out(self):
        repo = self.fake.repos["plain"]
        path = ".github/workflows/ci.yml"
        repo["branches"]["main"][path] = "new"
        repo["branches"]["stale"] = {path: "old"}
        repo["changed"]["stale"] = ["README.md"]
        repo["branches"]["reviewed"] = {path: "newer"}
        repo["changed"]["reviewed"] = [path]
        head = {"ref": "reviewed", "repo": {"full_name": "someone/plain"}}
        repo["pulls"].append({"head": head})
        self.assertEqual(self.problems(), [])
        # A fork's pull request does not vouch for a branch here with the same name.
        head["repo"]["full_name"] = "mallory/plain"
        self.assertEqual(len(self.problems()), 1)

    def test_branch_without_shared_history_is_reported(self):
        self.fake.repos["plain"]["branches"]["orphan"] = {".github/workflows/x.yml": "x"}
        self.assertEqual(len(self.problems()), 1)


class CoverageTest(Base):
    def test_new_public_repo_is_reported(self):
        del self.config["repos"]["later"]
        out = self.run_harden("check")[1]
        self.assertIn("later: coverage: public repo is not in config", out)


if __name__ == "__main__":
    unittest.main()
