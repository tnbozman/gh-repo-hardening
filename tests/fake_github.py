"""An in-memory stand-in for the parts of the GitHub API this project uses."""

import base64
import hashlib
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


def new_repo(owner, name):
    """A repo as GitHub creates it, before any hardening."""
    return {
        "meta": {
            "id": abs(hash(name)) % 100000,
            "name": name,
            "full_name": f"{owner}/{name}",
            "default_branch": "main",
            "private": False,
            "fork": False,
            "archived": False,
            "security_and_analysis": {
                "secret_scanning": {"status": "disabled"},
                "secret_scanning_push_protection": {"status": "disabled"},
            },
        },
        "permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": False},
        "selected": {"github_owned_allowed": True, "verified_allowed": True, "patterns_allowed": []},
        "workflow": {
            "default_workflow_permissions": "write",
            "can_approve_pull_request_reviews": True,
        },
        "fork-pr-contributor-approval": {"approval_policy": "first_time_contributors"},
        "flags": {},
        "codeql": {"state": "not-configured"},
        "rulesets": {},
        "policies": {},
        "environments": {},
        "keys": [],
        "hooks": [],
        "runners": [],
        "collaborators": [{"login": owner, "role_name": "admin"}],
        "pulls": [],
        # Branch name to {path: contents}.
        "branches": {"main": {"README.md": "hello"}},
        # Branch name to the paths it changed. A branch left out has no shared history.
        "changed": {},
    }


class FakeGitHub:
    """`read_only` makes it answer the way GitHub answers a read-only token."""

    def __init__(self, owner, names):
        self.owner = owner
        self.repos = {name: new_repo(owner, name) for name in names}
        self.read_only = False
        self.writes = []
        self.next_id = 100
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def handle_any(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                url = urlsplit(self.path)
                path = re.sub(r"^/api/v3", "", url.path)
                if self.command != "GET":
                    fake.writes.append(f"{self.command} {path}")
                status, response = fake.answer(self.command, path, parse_qs(url.query), body)
                raw = b"" if response is None else json.dumps(response).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_PUT = do_POST = do_PATCH = do_DELETE = handle_any

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def answer(self, method, path, query, body):
        not_found = (404, {"message": f"no fake for {method} {path}"})
        if self.read_only and method != "GET":
            return 403, {"message": "read-only token"}
        if path == f"/users/{self.owner}/repos":
            return 200, self.page([repo["meta"] for repo in self.repos.values()], query)
        if path.startswith("/users/") or path == "/user":
            return 200, {"login": self.owner, "id": 1, "type": "User"}
        match = re.fullmatch(rf"/repos/{self.owner}/([^/]+)(/.*)?", path)
        if not match or match[1] not in self.repos:
            return not_found
        return self.answer_repo(self.repos[match[1]], method, match[2] or "", query, body) or not_found

    def page(self, items, query):
        size = int(query.get("per_page", ["30"])[0])
        start = (int(query.get("page", ["1"])[0]) - 1) * size
        return items[start : start + size]

    def answer_repo(self, repo, method, path, query, body):
        if path == "":
            if method == "PATCH":
                repo["meta"]["security_and_analysis"].update(body["security_and_analysis"])
            return 200, repo["meta"]

        stored = {
            "/actions/permissions": repo["permissions"],
            "/actions/permissions/selected-actions": repo["selected"],
            "/actions/permissions/workflow": repo["workflow"],
            "/actions/permissions/fork-pr-contributor-approval": repo["fork-pr-contributor-approval"],
        }.get(path)
        if stored is not None:
            if method == "PUT":
                stored.update(body)
                return 204, None
            return 200, stored
        if path == "/code-scanning/default-setup":
            repo["codeql"].update(body or {})
            return 200, repo["codeql"]

        flag = path.strip("/")
        if flag in (
            "vulnerability-alerts",
            "automated-security-fixes",
            "immutable-releases",
            "private-vulnerability-reporting",
        ):
            if method != "GET":
                repo["flags"][flag] = method == "PUT"
                return 204, None
            on = repo["flags"].get(flag, False)
            if flag == "vulnerability-alerts":
                return (204, None) if on else (404, {"message": "off"})
            return 200, {"enabled": on, "paused": False}

        lists = {"/keys": "keys", "/hooks": "hooks", "/collaborators": "collaborators", "/pulls": "pulls"}
        if path in lists:
            return 200, self.page(repo[lists[path]], query)
        if path == "/actions/runners":
            return 200, {"runners": self.page(repo["runners"], query)}
        if path.startswith("/rulesets"):
            return self.answer_stored(repo["rulesets"], method, path[len("/rulesets") :], query, body)
        if path.startswith("/actions/policies"):
            if self.read_only:
                return 403, {"message": "needs write access"}
            rest = path[len("/actions/policies") :]
            return self.answer_stored(repo["policies"], method, rest, query, body, "policies")
        if path.startswith("/environments/"):
            return self.answer_environment(repo, method, path, query, body)
        return self.answer_git(repo, path, query)

    def answer_stored(self, store, method, rest, query, body, key=None):
        if rest == "":
            if method == "POST":
                self.next_id += 1
                store[self.next_id] = {"id": self.next_id, "node_id": "x", **body}
                return 201, store[self.next_id]
            # Like GitHub, the list leaves out the rules.
            items = [{"id": item["id"], "name": item["name"]} for item in store.values()]
            items = self.page(items, query)
            return 200, {key: items} if key else items
        item_id = int(rest.strip("/"))
        if item_id not in store:
            return None
        if method == "PUT":
            store[item_id].update(body)
        elif method == "DELETE":
            del store[item_id]
            return 204, None
        item = dict(store[item_id])
        if key is None:
            item.setdefault("bypass_actors", [])
            if self.read_only:
                del item["bypass_actors"]
        return 200, item

    def answer_environment(self, repo, method, path, query, body):
        name, _, rest = path[len("/environments/") :].partition("/")
        environments = repo["environments"]
        if rest == "":
            if method == "PUT":
                environments[name] = {
                    "id": 1,
                    "name": name,
                    "can_admins_bypass": body["can_admins_bypass"],
                    "deployment_branch_policy": body["deployment_branch_policy"],
                    "protection_rules": [
                        {
                            "id": 1,
                            "type": "required_reviewers",
                            "prevent_self_review": body["prevent_self_review"],
                            "reviewers": [
                                {"type": r["type"], "reviewer": {"id": r["id"]}}
                                for r in body["reviewers"]
                            ],
                        }
                    ],
                    "policies": environments.get(name, {}).get("policies", {}),
                }
            if name not in environments:
                return None
            return 200, {k: v for k, v in environments[name].items() if k != "policies"}
        if name not in environments:
            return None
        store = environments[name]["policies"]
        rest = rest[len("deployment-branch-policies") :]
        if rest == "" and method == "GET":
            return 200, {"branch_policies": self.page(list(store.values()), query)}
        return self.answer_stored(store, method, rest, query, body)

    def answer_git(self, repo, path, query):
        branches = repo["branches"]
        if path == "/branches":
            items = [{"name": name, "commit": {"sha": f"commit-{name}"}} for name in branches]
            return 200, self.page(items, query)
        if path.startswith("/branches/") and path[len("/branches/") :] in branches:
            return 200, {"commit": {"sha": f"commit-{path[len('/branches/'):]}"}}
        if path.startswith("/git/trees/commit-"):
            files = branches[path[len("/git/trees/commit-") :]]
            tree = [{"path": p, "type": "blob", "sha": blob_sha(text)} for p, text in files.items()]
            return 200, {"tree": tree, "truncated": False}
        if path.startswith("/git/blobs/"):
            for files in branches.values():
                for text in files.values():
                    if blob_sha(text) == path[len("/git/blobs/") :]:
                        return 200, {"content": base64.b64encode(text.encode()).decode()}
        if path.startswith("/compare/"):
            branch = path.split("...")[1]
            if branch in repo["changed"]:
                return 200, {"files": [{"filename": name} for name in repo["changed"][branch]]}
        return None


def blob_sha(text):
    raw = text.encode()
    return hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest()
