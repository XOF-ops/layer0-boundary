#!/usr/bin/env python3
"""Stateless pure-stdlib CLI verifying ``/admit sha256:<hex>`` against live GitHub Issue REST JSON."""

from __future__ import annotations

import argparse
import os
import sys
from urllib.request import Request, urlopen

from layer0_boundary import jcs_loads_strict, jcs_sha256, verify_admit_digest


def _gh_get_json(url: str, token: str):
    req = Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "layer0-boundary-attest/0.2",
        },
    )
    with urlopen(req, timeout=15) as resp:
        return jcs_loads_strict(resp.read().decode("utf-8", errors="strict"))


def verify_issue_admit(*, repo: str, issue_number: int, owner_login: str, token: str) -> dict[str, object]:
    base = f"https://api.github.com/repos/{repo}/issues/{issue_number}"
    issue = _gh_get_json(base, token)
    if issue.get("pull_request") is not None or str(issue.get("state") or "").lower() != "open":
        return {"ok": False, "reason": "issue_not_open_or_is_pr"}

    canonical = {
        "body": str(issue.get("body") or "").replace("\r\n", "\n").replace("\r", "\n").strip(),
        "issue_number": int(issue_number),
        "title": str(issue.get("title") or "").replace("\r\n", "\n").replace("\r", "\n").strip(),
    }
    digest = jcs_sha256(canonical)

    comments = _gh_get_json(f"{base}/comments?per_page=100", token)
    for comment in reversed(list(comments)):
        user = (comment.get("user") or {}).get("login")
        assoc = comment.get("author_association")
        body = str(comment.get("body") or "")
        if user == owner_login and assoc == "OWNER" and verify_admit_digest(body, digest):
            return {"ok": True, "canonical_sha256": digest, "comment_id": comment.get("id")}
    return {"ok": False, "reason": "admit_digest_mismatch_or_missing", "canonical_sha256": digest}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True, help="owner/repo")
    ap.add_argument("--issue", required=True, type=int)
    ap.add_argument("--owner", required=True)
    args = ap.parse_args()
    token = os.environ.get("GITHUB_TOKEN", "")
    if not token:
        print("GITHUB_TOKEN required", file=sys.stderr)
        return 2
    res = verify_issue_admit(repo=args.repo, issue_number=args.issue, owner_login=args.owner, token=token)
    print(res)
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
