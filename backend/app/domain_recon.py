from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from .scope import parse_scope, target_is_authorized


CRT_SH_URL = "https://crt.sh/"
DNS_OVER_HTTPS_URL = "https://cloudflare-dns.com/dns-query"
MAX_CERTIFICATE_NAMES = 500
MAX_DISCOVERED_HOSTS = 100
DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


@dataclass(frozen=True, slots=True)
class DomainObservation:
    host: str
    source: str
    detail: str
    addresses: tuple[str, ...] = ()
    in_scope: bool = False


def _domain_scope_hosts(scopes: list[str]) -> set[str]:
    hosts: set[str] = set()
    for value in scopes:
        scope = parse_scope(value)
        if scope.kind in {"domain", "wildcard", "origin"} and scope.host:
            hosts.add(scope.host)
    return hosts


def _normalize_host(value: str) -> str:
    host = value.strip().lower().rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    return host


def _matches_scope_host(host: str, scope_hosts: set[str]) -> bool:
    return any(
        host == root or host.endswith(f".{root}")
        for root in scope_hosts
    )


def _parse_certificate_names(payload: Any) -> list[str]:
    if not isinstance(payload, list):
        raise ValueError("crt.sh 返回结构无效")
    names: list[str] = []
    for row in payload:
        if not isinstance(row, dict):
            continue
        value = str(row.get("name_value") or "")
        for candidate in re.split(r"[\n,]+", value):
            host = _normalize_host(candidate)
            if host and DOMAIN_PATTERN.fullmatch(host):
                names.append(host)
    return list(dict.fromkeys(names))[:MAX_CERTIFICATE_NAMES]


async def _certificate_hosts(
    client: httpx.AsyncClient,
    root_hosts: set[str],
) -> tuple[list[str], list[str]]:
    discovered: list[str] = []
    limitations: list[str] = []
    for root in sorted(root_hosts):
        try:
            response = await client.get(
                CRT_SH_URL,
                params={"q": f"%.{root}", "output": "json"},
            )
            response.raise_for_status()
            names = _parse_certificate_names(response.json())
        except (httpx.HTTPError, ValueError) as exc:
            limitations.append(f"证书透明查询失败：{root}（{exc}）")
            continue
        discovered.extend(names)
        if len(discovered) >= MAX_CERTIFICATE_NAMES:
            break
    return list(dict.fromkeys(discovered))[:MAX_CERTIFICATE_NAMES], limitations


async def _dns_addresses(
    client: httpx.AsyncClient,
    host: str,
) -> tuple[list[str], str]:
    try:
        response = await client.get(
            DNS_OVER_HTTPS_URL,
            params={"name": host, "type": "A"},
            headers={"accept": "application/dns-json"},
        )
        response.raise_for_status()
        payload = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        return [], str(exc)
    answers = payload.get("Answer") if isinstance(payload, dict) else None
    if not isinstance(answers, list):
        return [], ""
    return (
        sorted(
            {
                str(answer.get("data") or "").strip()
                for answer in answers
                if isinstance(answer, dict)
                and answer.get("type") == 1
                and str(answer.get("data") or "").strip()
            }
        ),
        "",
    )


async def discover_domain_surface(
    *,
    target: str,
    scopes: list[str],
    max_hosts: int = 20,
) -> dict[str, Any]:
    scope_hosts = _domain_scope_hosts(scopes)
    target_host = (urlsplit(target).hostname or "").lower()
    if not any(
        parse_scope(value).kind in {"domain", "wildcard"}
        for value in scopes
    ):
        return {
            "status": "skipped",
            "reason": "当前授权范围不包含域名，未执行域名发现。",
            "observations": [],
            "limitations": [],
        }
    if target_host:
        scope_hosts.add(target_host)
    limit = max(1, min(max_hosts, MAX_DISCOVERED_HOSTS))
    timeout = httpx.Timeout(12.0, connect=5.0)
    limitations: list[str] = []
    observations: list[DomainObservation] = []
    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": "AIPentest-Domain-Recon/0.1"},
    ) as client:
        certificate_hosts, certificate_limits = await _certificate_hosts(
            client,
            scope_hosts,
        )
        limitations.extend(certificate_limits)
        candidates = list(
            dict.fromkeys(
                [
                    *sorted(scope_hosts),
                    *certificate_hosts,
                ]
            )
        )
        in_scope_candidates = [
            host
            for host in candidates
            if _matches_scope_host(host, scope_hosts)
            and target_is_authorized(f"https://{host}/", scopes)
        ][:limit]
        for host in in_scope_candidates:
            addresses, error = await _dns_addresses(client, host)
            if error:
                limitations.append(f"DNS 查询失败：{host}（{error}）")
            observations.append(
                DomainObservation(
                    host=host,
                    source=(
                        "certificate_transparency"
                        if host in certificate_hosts
                        else "scope"
                    ),
                    detail=(
                        "证书透明日志"
                        if host in certificate_hosts
                        else "授权域名"
                    ),
                    addresses=tuple(addresses),
                    in_scope=True,
                )
            )
    return {
        "status": "completed" if observations else "empty",
        "observations": [
            {
                "host": item.host,
                "source": item.source,
                "detail": item.detail,
                "addresses": list(item.addresses),
                "in_scope": item.in_scope,
            }
            for item in observations
        ],
        "limitations": list(dict.fromkeys(limitations)),
    }
