from __future__ import annotations

from difflib import SequenceMatcher
from collections.abc import Callable
from typing import Any

from .agent.request_policy import (
    _request_get_has_state_change_hint,
)
from .agent.request_spec import PlannedProbe
from .agent.scanner import FetchedPage, run_probes
from .scope import validate_safe_path


SOFT_404_BASELINE = "/__aipentest_soft_404_probe__"
SAFE_PATH_CANDIDATE = PlannedProbe(
    path="/__aipentest_path_candidate__",
    purpose="判断候选路径是否会被风险策略判为状态变更",
)


def _is_destructive_get(path: str) -> bool:
    return _request_get_has_state_change_hint(
        SAFE_PATH_CANDIDATE.model_copy(update={"path": path})
    )


PATH_WORDLIST = (
    "/admin",
    "/login",
    "/api",
    "/api/v1",
    "/api/v2",
    "/api/docs",
    "/api-docs",
    "/swagger",
    "/swagger-ui",
    "/swagger.json",
    "/openapi.json",
    "/graphql",
    "/graphiql",
    "/health",
    "/healthz",
    "/actuator",
    "/actuator/health",
    "/metrics",
    "/debug",
    "/console",
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/static/",
    "/uploads/",
    "/files/",
    "/backup/",
    "/backup.zip",
    "/.git/HEAD",
    "/.env",
    "/config.json",
    "/server-status",
)
MAX_PATH_PROBES = 16


def _normalized_body(page: FetchedPage) -> str:
    return " ".join(page.text.split()).lower()[:8000]


def _looks_like_soft_404(
    page: FetchedPage,
    baseline: FetchedPage,
) -> bool:
    if page.status != baseline.status:
        return False
    page_body = _normalized_body(page)
    baseline_body = _normalized_body(baseline)
    if page_body == baseline_body:
        return True
    if not page_body or not baseline_body:
        return False
    return (
        SequenceMatcher(
            None,
            page_body[:4000],
            baseline_body[:4000],
        ).ratio()
        >= 0.96
    )


async def discover_paths(
    *,
    target: str,
    scopes: list[str],
    max_requests: int = 12,
    known_paths: set[str] | None = None,
    seed_paths: list[str] | None = None,
    allow_state_changing_gets: bool = False,
    headers: dict[str, str] | None = None,
    on_page: Callable[[FetchedPage], None] | None = None,
) -> dict[str, Any]:
    available = max(0, min(max_requests - 1, MAX_PATH_PROBES))
    if available < 1:
        return {
            "status": "skipped",
            "reason": "剩余请求预算不足，未执行主动路径发现。",
            "observations": [],
            "discovered_paths": [],
            "limitations": [],
            "requests_made": 0,
        }
    known = known_paths or set()
    deferred: list[str] = []
    usable_seeds: list[str] = []
    for seed in seed_paths or []:
        raw_seed = str(seed)
        if not raw_seed.startswith("/"):
            continue
        try:
            validate_safe_path(raw_seed)
        except ValueError:
            continue
        usable_seeds.append(raw_seed)
    candidates = list(
        dict.fromkeys(
            [
                *usable_seeds,
                *PATH_WORDLIST,
            ]
        )
    )
    if not allow_state_changing_gets:
        deferred = [
            path for path in candidates if _is_destructive_get(path)
        ]
        candidates = [
            path for path in candidates if not _is_destructive_get(path)
        ]
    candidates = [
        path
        for path in candidates
        if path not in known
    ][:available]
    probe_kwargs = {"headers": headers} if headers else {}
    if on_page is not None:
        probe_kwargs["on_page"] = on_page
    pages = await run_probes(
        target,
        scopes,
        [SOFT_404_BASELINE, *candidates],
        **probe_kwargs,
    )
    if not pages:
        raise RuntimeError("主动路径发现没有返回任何 HTTP 响应")
    baseline = pages[0]
    observations: list[dict[str, Any]] = []
    discovered: list[str] = []
    limitations: list[str] = []
    for page in pages[1:]:
        soft_404 = _looks_like_soft_404(page, baseline)
        interesting = (
            not soft_404
            and (
                200 <= page.status < 400
                or page.status in {401, 403}
            )
        )
        observation = {
            "path": page.path,
            "status": page.status,
            "content_type": page.content_type,
            "content_length": len(page.body),
            "request_key": page.request_key,
            "soft_404": soft_404,
            "interesting": interesting,
        }
        observations.append(observation)
        if interesting:
            discovered.append(page.path)
        if page.status >= 500:
            limitations.append(
                f"路径 {page.path} 返回 HTTP {page.status}，未作为有效入口。"
            )
    if baseline.status >= 500:
        limitations.append(
            f"软 404 基线返回 HTTP {baseline.status}，结果解释需谨慎。"
        )
    return {
        "status": "completed",
        "pages": pages,
        "baseline": {
            "path": baseline.path,
            "status": baseline.status,
            "content_type": baseline.content_type,
            "content_length": len(baseline.body),
        },
        "observations": observations,
        "discovered_paths": discovered,
        "deferred_state_changing_gets": deferred,
        "limitations": limitations,
        "requests_made": len(pages),
    }
