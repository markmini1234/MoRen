from __future__ import annotations

import asyncio
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from app import config as config_module
from app import repo_updates


def _configure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(config_module, "config", test_config)
    monkeypatch.setattr(repo_updates, "config", test_config)
    monkeypatch.setattr(
        repo_updates,
        "_repository_config",
        lambda: ("markmini1234/MoRen", "git-origin"),
    )
    monkeypatch.setattr(
        repo_updates,
        "_local_git_state",
        lambda: {
            "current_commit": "a" * 40,
            "current_commit_short": "aaaaaaa",
            "current_commit_subject": "current commit",
            "current_commit_date": "2026-12-30T00:00:00+00:00",
            "branch": "main",
            "tracked_by_git": True,
        },
    )


def _mock_client(monkeypatch: pytest.MonkeyPatch, handler) -> None:
    real_client = httpx.AsyncClient

    def client_factory(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(repo_updates.httpx, "AsyncClient", client_factory)


def test_check_repo_update_detects_new_commits(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(
            200,
            json={
                "status": "behind",
                "ahead_by": 2,
                "behind_by": 0,
                "commits": [
                    {
                        "sha": "b" * 40,
                        "commit": {
                            "message": "fix: first\nbody",
                            "committer": {"date": "2026-12-30T01:00:00Z"},
                        },
                    },
                    {
                        "sha": "c" * 40,
                        "commit": {
                            "message": "feat: second",
                            "committer": {"date": "2026-12-30T02:00:00Z"},
                        },
                    },
                ],
                "head_commit": {
                    "sha": "c" * 40,
                    "commit": {
                        "message": "feat: second",
                        "committer": {"date": "2026-12-30T02:00:00Z"},
                    },
                },
            },
        )

    _mock_client(monkeypatch, handler)
    result = asyncio.run(repo_updates.check_repo_update())
    assert result["status"] == "update_available"
    assert result["update_available"] is True
    assert result["commits_behind"] == 2
    assert result["latest_commit_short"] == "ccccccc"
    assert len(result["commits"]) == 2
    assert result["commits"][0]["short_sha"] == "ccccccc"
    assert "compare" in seen[0]
    assert "aaaaaaa" in seen[0]
    assert repo_updates.cached_repo_update()["update_available"] is True


def test_check_repo_update_distinguishes_local_ahead(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"status": "ahead", "ahead_by": 0, "behind_by": 3, "commits": []},
        )

    _mock_client(monkeypatch, handler)
    result = asyncio.run(repo_updates.check_repo_update())
    assert result["status"] == "ahead"
    assert result["update_available"] is False
    assert result["commits_ahead"] == 3


def test_cached_repo_update_invalidates_when_commit_changes(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"status": "identical", "ahead_by": 0, "behind_by": 0, "commits": []},
        )

    _mock_client(monkeypatch, handler)
    asyncio.run(repo_updates.check_repo_update())
    assert repo_updates.cached_repo_update()["status"] == "up_to_date"
    monkeypatch.setattr(
        repo_updates,
        "_local_git_state",
        lambda: {
            "current_commit": "d" * 40,
            "current_commit_short": "ddddddd",
            "current_commit_subject": "next commit",
            "current_commit_date": "2026-12-30T03:00:00+00:00",
            "branch": "main",
            "tracked_by_git": True,
        },
    )
    assert repo_updates.cached_repo_update()["status"] == "never_checked"


def test_check_repo_update_reports_rate_limit(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            headers={"x-ratelimit-remaining": "0"},
            json={"message": "API rate limit exceeded"},
        )

    _mock_client(monkeypatch, handler)
    with pytest.raises(RuntimeError, match="请求次数已达上限"):
        asyncio.run(repo_updates.check_repo_update())


def test_check_repo_update_reports_network_error_class(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("", request=request)

    _mock_client(monkeypatch, handler)
    with pytest.raises(RuntimeError, match="ReadTimeout"):
        asyncio.run(repo_updates.check_repo_update())
