"""Open a GitHub pull request proposing a confirmed false-positive corpus case.

Uses only Python stdlib (`urllib.request`) and GitHub REST API v3.
Requires `GITHUB_TOKEN` and `GITHUB_REPOSITORY` (e.g. `owner/repo`) in the environment.
When unconfigured, returns `None` cleanly so callers can fall back to copyable JSON.
"""

from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.request
from typing import Any


def _gh_request(
    method: str,
    url: str,
    token: str,
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(  # noqa: S310
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "Kavach-Accuracy-Lab/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=15.0) as resp:  # noqa: S310
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else {}


def open_corpus_case_pr(
    corpus_case: dict[str, Any],
    *,
    corpus_repo_path: str = "backend/app/tests/accuracy/corpus.json",
    base_branch: str = "main",
) -> str | None:
    """Create a branch, append `corpus_case` to `corpus.json`, and open a GitHub PR.

    Returns the PR HTML URL on success, or ``None`` if GitHub credentials are not set.
    """
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not token or not repo:
        return None

    case_id = str(corpus_case.get("id") or "confirmed-fp").strip()
    branch = f"accuracy/corpus-{case_id}"[:80]
    api = f"https://api.github.com/repos/{repo}"

    try:
        ref = _gh_request("GET", f"{api}/git/ref/heads/{base_branch}", token)
        base_sha = str(ref["object"]["sha"])
        _gh_request(
            "POST",
            f"{api}/git/refs",
            token,
            {"ref": f"refs/heads/{branch}", "sha": base_sha},
        )
        file_resp = _gh_request(
            "GET",
            f"{api}/contents/{corpus_repo_path}?ref={branch}",
            token,
        )
        content_bytes = base64.b64decode(str(file_resp["content"]))
        corpus = json.loads(content_bytes.decode("utf-8"))
        existing = {str(c.get("id")) for c in corpus.get("cases", [])}
        if case_id not in existing:
            corpus.setdefault("cases", []).append(corpus_case)
        updated = base64.b64encode(
            (json.dumps(corpus, indent=2) + "\n").encode("utf-8")
        ).decode("ascii")
        _gh_request(
            "PUT",
            f"{api}/contents/{corpus_repo_path}",
            token,
            {
                "message": f"test(accuracy): add confirmed false-positive case {case_id}",
                "content": updated,
                "sha": file_resp["sha"],
                "branch": branch,
            },
        )
        pr = _gh_request(
            "POST",
            f"{api}/pulls",
            token,
            {
                "title": f"test(accuracy): add corpus case {case_id}",
                "head": branch,
                "base": base_branch,
                "body": (
                    "Automated PR generated from a confirmed false-positive in the "
                    "Kavach Accuracy Lab review queue."
                ),
            },
        )
        return str(pr.get("html_url") or "") or None
    except (urllib.error.URLError, KeyError, ValueError, OSError):
        return None
