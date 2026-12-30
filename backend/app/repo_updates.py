"""GitHub repository update status for the local deployment."""

from __future__ import annotations

import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from .config import config
from .netguard import assert_safe_endpoint


DEFAULT_REPOSITORY = "markmini1234/MoRen"
DEFAULT_BRANCH = "main"
CACHE_FILENAME = "repo_update_status.json"
GITHUB_API_VERSION = "2022-11-28"
REQUEST_TIMEOUT_SECONDS = 15.0
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_LISTED_COMMITS = 8
_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_REPO_PART_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_REMOTE_RE = re.compile(
    r"^(?:https?://github\.com/|git@github\.com:)([^/]+/[^/]+?)(?:\.git)?/?$",
    re.IGNORECASE,
)


def _git(*args: str) -> str:
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=config.root_dir,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return completed.stdout.strip() if completed.returncode == 0 else ""


def _parse_github_repository(value: str) -> str:
    match = _REMOTE_RE.fullmatch(value.strip())
    if not match:
        return ""
    parts = match.group(1).removesuffix(".git").split("/", 1)
    if len(parts) != 2:
        return ""
    owner, repo = parts
    if not (_REPO_PART_RE.fullmatch(owner) and _REPO_PART_RE.fullmatch(repo)):
        return ""
    return f"{owner}/{repo}"


def _repository_config() -> tuple[str, str]:
    configured = os.environ.get("AIPENTEST_GITHUB_REPO", "").strip()
    if configured:
        parsed = _parse_github_repository(
            configured
            if "://" in configured or configured.startswith("git@")
            else f"https://github.com/{configured}"
        )
        if parsed:
            return parsed, "env"
    remote = _git("remote", "get-url", "origin")
    parsed = _parse_github_repository(remote)
    if parsed:
        return parsed, "git-origin"
    return DEFAULT_REPOSITORY, "default"


def _local_git_state() -> dict[str, Any]:
    commit = _git("rev-parse", "HEAD")
    if not _COMMIT_RE.fullmatch(commit):
        commit = os.environ.get("AIPENTEST_BUILD_COMMIT", "").strip()
    if not _COMMIT_RE.fullmatch(commit):
        commit = ""
    branch = _git("rev-parse", "--abbrev-ref", "HEAD")
    if branch == "HEAD" or not branch:
        branch = os.environ.get("AIPENTEST_GITHUB_BRANCH", "").strip() or DEFAULT_BRANCH
    subject = _git("log", "-1", "--format=%s") if commit else ""
    committed_at = _git("log", "-1", "--format=%cI") if commit else ""
    return {
        "current_commit": commit,
        "current_commit_short": commit[:7],
        "current_commit_subject": subject[:240],
        "current_commit_date": committed_at,
        "branch": branch,
        "tracked_by_git": bool(commit),
    }


def _base_status() -> dict[str, Any]:
    repository, repository_source = _repository_config()
    local = _local_git_state()
    return {
        "repository": repository,
        "repository_url": f"https://github.com/{repository}",
        "repository_source": repository_source,
        "branch": local["branch"],
        "current_commit": local["current_commit"],
        "current_commit_short": local["current_commit_short"],
        "current_commit_subject": local["current_commit_subject"],
        "current_commit_date": local["current_commit_date"],
        "tracked_by_git": local["tracked_by_git"],
        "status": "never_checked" if local["current_commit"] else "unsupported",
        "update_available": False,
        "commits_behind": 0,
        "commits_ahead": 0,
        "latest_commit": "",
        "latest_commit_short": "",
        "latest_commit_subject": "",
        "latest_commit_date": "",
        "latest_commit_url": "",
        "compare_url": "",
        "commits": [],
        "checked_at": "",
        "detail": "",
    }


def _cache_path() -> Path:
    return config.data_dir / CACHE_FILENAME


def _read_cache() -> dict[str, Any] | None:
    path = _cache_path()
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    if not isinstance(payload.get("repository"), str):
        return None
    if not isinstance(payload.get("current_commit"), str):
        return None
    return payload


def _write_cache(payload: dict[str, Any]) -> None:
    path = _cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    temporary.replace(path)


def _parse_commits(payload: dict[str, Any], repository: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    raw_commits = payload.get("commits")
    if not isinstance(raw_commits, list):
        return rows
    for raw in raw_commits:
        if not isinstance(raw, dict):
            continue
        commit = raw.get("commit")
        if not isinstance(commit, dict):
            continue
        author = commit.get("author")
        committer = commit.get("committer")
        metadata = committer if isinstance(committer, dict) else author
        if not isinstance(metadata, dict):
            metadata = {}
        sha = str(raw.get("sha") or "")
        if not _COMMIT_RE.fullmatch(sha):
            continue
        message = str(commit.get("message") or "").strip()
        rows.append(
            {
                "sha": sha,
                "short_sha": sha[:7],
                "subject": message.splitlines()[0][:240] if message else "",
                "date": str(metadata.get("date") or ""),
                "url": f"https://github.com/{repository}/commit/{sha}",
            }
        )
    return rows


def _commit_count(payload: dict[str, Any], key: str) -> int:
    try:
        return max(0, int(payload.get(key) or 0))
    except (TypeError, ValueError) as exc:
        raise RuntimeError("GitHub 更新检查响应格式异常") from exc


def _status_for(remote_ahead: int, local_ahead: int) -> str:
    if remote_ahead > 0 and local_ahead > 0:
        return "diverged"
    if remote_ahead > 0:
        return "update_available"
    if local_ahead > 0:
        return "ahead"
    return "up_to_date"


def _latest_commit(
    payload: dict[str, Any],
    repository: str,
    commits: list[dict[str, str]],
) -> dict[str, str]:
    head = payload.get("head_commit")
    if isinstance(head, dict):
        sha = str(head.get("sha") or "")
        commit = head.get("commit")
        if len(sha) >= 7 and isinstance(commit, dict):
            message = str(commit.get("message") or "").strip()
            committer = commit.get("committer")
            if not isinstance(committer, dict):
                committer = {}
            return {
                "sha": sha,
                "short_sha": sha[:7],
                "subject": message.splitlines()[0][:240] if message else "",
                "date": str(committer.get("date") or ""),
                "url": f"https://github.com/{repository}/commit/{sha}",
            }
    return commits[-1] if commits else {}


async def check_repo_update() -> dict[str, Any]:
    base = _base_status()
    repository = base["repository"]
    current_commit = base["current_commit"]
    branch = base["branch"]
    if not current_commit:
        return {
            **base,
            "detail": "当前部署未包含可识别的 Git 提交信息，无法比较 GitHub 更新。",
        }
    compare_url = (
        f"https://github.com/{repository}/compare/{current_commit}...{branch}"
    )
    api_url = (
        f"https://api.github.com/repos/{repository}/compare/"
        f"{current_commit}...{branch}"
    )
    assert_safe_endpoint(api_url)
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "MoRen-Update-Check",
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
    }
    token = (
        os.environ.get("AIPENTEST_GITHUB_TOKEN", "").strip()
        or os.environ.get("GITHUB_TOKEN", "").strip()
    )
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(REQUEST_TIMEOUT_SECONDS, connect=6.0),
            follow_redirects=False,
            headers=headers,
        ) as client:
            response = await client.get(api_url)
    except httpx.HTTPError as exc:
        reason = str(exc) or type(exc).__name__
        raise RuntimeError(f"GitHub 更新检查请求失败：{reason}") from exc
    if response.status_code == 404:
        raise RuntimeError("当前提交不在 GitHub 仓库中，可能尚未推送或分支已变更。")
    if (
        response.status_code == 403
        and response.headers.get("x-ratelimit-remaining") == "0"
    ):
        raise RuntimeError("GitHub API 请求次数已达上限，请稍后再试。")
    if response.status_code >= 400:
        detail = ""
        try:
            body = response.json()
            if isinstance(body, dict):
                detail = str(body.get("message") or "")
        except ValueError:
            detail = ""
        raise RuntimeError(
            f"GitHub 更新检查失败（HTTP {response.status_code}）"
            + (f"：{detail[:160]}" if detail else "")
        )
    if len(response.content) > MAX_RESPONSE_BYTES:
        raise RuntimeError("GitHub 更新检查响应过大。")
    try:
        payload = response.json()
    except ValueError as exc:
        raise RuntimeError("GitHub 更新检查响应不是有效 JSON。") from exc
    if not isinstance(payload, dict):
        raise RuntimeError("GitHub 更新检查响应格式异常。")
    remote_ahead = _commit_count(payload, "ahead_by")
    local_ahead = _commit_count(payload, "behind_by")
    commits = _parse_commits(payload, repository)
    latest = _latest_commit(payload, repository, commits)
    status = _status_for(remote_ahead, local_ahead)
    detail = {
        "update_available": f"发现 {remote_ahead} 个新提交。",
        "diverged": f"发现 {remote_ahead} 个远端新提交，本地另有 {local_ahead} 个提交。",
        "up_to_date": "当前提交与 GitHub 分支一致。",
        "ahead": f"本地领先 GitHub {local_ahead} 个提交。",
    }[status]
    result = {
        **base,
        "status": status,
        "update_available": remote_ahead > 0,
        "commits_behind": remote_ahead,
        "commits_ahead": local_ahead,
        "latest_commit": latest.get("sha", ""),
        "latest_commit_short": latest.get("short_sha", ""),
        "latest_commit_subject": latest.get("subject", ""),
        "latest_commit_date": latest.get("date", ""),
        "latest_commit_url": latest.get("url", ""),
        "compare_url": compare_url,
        "commits": commits[-MAX_LISTED_COMMITS:][::-1],
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "detail": detail,
    }
    _write_cache(result)
    return result


def cached_repo_update() -> dict[str, Any]:
    base = _base_status()
    cached = _read_cache()
    if not cached:
        return base
    if (
        cached.get("repository") != base["repository"]
        or cached.get("current_commit") != base["current_commit"]
        or cached.get("branch") != base["branch"]
    ):
        return base
    return {**base, **cached}
