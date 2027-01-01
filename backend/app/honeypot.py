"""蜜罐识别与隔离策略。

只做响应信号评分、侦察面聚合和自动利用隔离，
不做隐蔽反侦察或规避对抗。
"""

from __future__ import annotations

import hashlib
import re
import statistics
import threading
import time
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from .agent.request_policy import request_risk_signals
from .agent.request_spec import PlannedProbe


SUSPICION_THRESHOLD = 50
MAX_BODY_SCAN = 65536
TARPIT_MS = 8000
SEVERE_TARPIT_MS = 20000
CATCH_ALL_PATHS = 4

KNOWN_HONEYPOT_PATTERN = re.compile(
    r"(?i)\b(cowrie|t-?pot|glastopf|conpot|dionaea|honeyd)\b"
)
HONEYPOT_HEADERS = (
    "x-honeypot",
    "x-honeypot-id",
    "x-canary",
    "x-canarytoken",
)
CANARY_MARKERS = (
    "canarytokens.com",
    "canarytoken",
    "thinkst",
)
GENERIC_MARKERS = (
    "this is a honeypot",
    "honeypot detected",
    "honeypot trap",
    "you have been caught",
)
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
KNOWN_SERVICE_PORTS = frozenset(
    {21, 22, 23, 25, 53, 110, 143, 445, 1433, 1521, 2222, 3306, 3389, 5432, 6379, 11211, 27017}
)
CANARY_FILE_HINTS = (
    "canarytokens",
    "canarytoken",
    "canary.txt",
    ".canary",
    "canary_file",
    "/canary",
)
VULNERABILITY_MARKERS = (
    "sql injection",
    "sql 注入",
    "cross-site scripting",
    "xss",
    "csrf",
    "command injection",
    "remote code execution",
    "path traversal",
    "ssrf",
    "file inclusion",
    "deserialization",
    "buffer overflow",
    "auth bypass",
)

_QUARANTINE_LOCK = threading.Lock()
_QUARANTINE_LAST_SLOT: dict[str, float] = {}


@dataclass(frozen=True, slots=True)
class HoneypotAssessment:
    score: int
    suspected: bool
    signals: tuple[str, ...] = ()
    action: str = "allow"

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "suspected": self.suspected,
            "action": self.action,
            "signals": list(self.signals),
            "threshold": SUSPICION_THRESHOLD,
        }


def _score(signals: Mapping[str, int]) -> HoneypotAssessment:
    ordered = sorted(
        signals.items(),
        key=lambda item: (-item[1], item[0]),
    )
    total = min(100, sum(weight for _, weight in ordered))
    suspected = total >= SUSPICION_THRESHOLD
    return HoneypotAssessment(
        score=total,
        suspected=suspected,
        signals=tuple(label for label, _ in ordered),
        action="quarantine" if suspected else "allow",
    )


def _response_signals(
    status: int,
    headers: Mapping[str, Any],
    body: Any,
    *,
    duration_ms: int = 0,
    path: str = "",
) -> dict[str, int]:
    normalized = {
        str(key).lower(): str(value)
        for key, value in headers.items()
    }
    if isinstance(body, bytes):
        text = body[:MAX_BODY_SCAN].decode("utf-8", errors="replace")
    else:
        text = str(body or "")[:MAX_BODY_SCAN]
    lowered = text.lower()
    signals: dict[str, int] = {}
    lowered_path = str(path or "").lower()
    if lowered_path and any(hint in lowered_path for hint in CANARY_FILE_HINTS):
        signals[f"canary_file:{lowered_path[:80]}"] = 50
    for name in HONEYPOT_HEADERS:
        if name in normalized:
            signals[f"header:{name}"] = 60
    server = normalized.get("server", "")
    server_match = KNOWN_HONEYPOT_PATTERN.search(server)
    if server_match:
        signals[f"server:{server_match.group(1).lower()}"] = 60
    for marker in sorted(set(KNOWN_HONEYPOT_PATTERN.findall(text))):
        signals[f"body:{marker.lower()}"] = 55
    for marker in CANARY_MARKERS:
        if marker in lowered:
            signals[f"body:{marker}"] = 50
    for marker in GENERIC_MARKERS:
        if marker in lowered:
            signals[f"body:{marker}"] = 40
    if 200 <= status < 400 and duration_ms >= TARPIT_MS:
        weight = 45 if duration_ms >= SEVERE_TARPIT_MS else 30
        signals[f"tarpit:{duration_ms}ms"] = weight
    return signals


def _port_mismatch_signals(url: str) -> dict[str, int]:
    try:
        port = urlsplit(str(url or "")).port
    except ValueError:
        return {}
    if port in KNOWN_SERVICE_PORTS:
        return {f"port_fingerprint_mismatch:port={port}": 25}
    return {}


def _infrastructure_signals(
    *,
    certificate: Mapping[str, Any] | None = None,
    asn: Mapping[str, Any] | None = None,
) -> dict[str, int]:
    signals: dict[str, int] = {}
    if isinstance(certificate, Mapping):
        if certificate.get("self_signed") is True or (
            certificate.get("issuer")
            and certificate.get("issuer") == certificate.get("subject")
        ):
            signals["tls:self_signed"] = 15
        if certificate.get("expired") is True:
            signals["tls:expired"] = 15
    if isinstance(asn, Mapping):
        kind = str(asn.get("type") or asn.get("category") or "").lower()
        if kind in {"vpn", "proxy", "tor", "anonymous"} or asn.get("anonymous") is True:
            signals["asn:anonymizing"] = 25
    return signals


def assess_infrastructure(
    *,
    certificate: Mapping[str, Any] | None = None,
    asn: Mapping[str, Any] | None = None,
) -> HoneypotAssessment:
    return _score(
        _infrastructure_signals(certificate=certificate, asn=asn)
    )


def assess_credential_attempts(
    attempts: Iterable[Mapping[str, Any]],
) -> HoneypotAssessment:
    successes: set[tuple[str, str]] = set()
    for attempt in attempts:
        if not isinstance(attempt, Mapping):
            continue
        if not (attempt.get("success") or attempt.get("logged_in")):
            continue
        username = str(attempt.get("username") or "").strip()
        password = str(attempt.get("password") or "").strip()
        if username or password:
            successes.add((username, password))
    signals: dict[str, int] = {}
    if len({password for _, password in successes}) >= 2:
        signals["credentials:always_valid"] = 55
    return _score(signals)


def assess_response(
    status: int,
    headers: Mapping[str, Any],
    body: Any,
    *,
    duration_ms: int = 0,
    path: str = "",
) -> HoneypotAssessment:
    return _score(
        _response_signals(
            status,
            headers,
            body,
            duration_ms=duration_ms,
            path=path,
        )
    )


def assess_recon_surface(
    *,
    base: Any | None = None,
    pages: Iterable[Any] = (),
    certificate: Mapping[str, Any] | None = None,
    asn: Mapping[str, Any] | None = None,
) -> HoneypotAssessment:
    collected = [
        page
        for page in (base, *list(pages))
        if page is not None
    ]
    signals: dict[str, int] = {}
    bodies_by_digest: dict[str, set[str]] = {}
    durations: list[int] = []
    for page in collected:
        status = int(getattr(page, "status", 0) or 0)
        body = getattr(page, "body", b"") or b""
        path = str(getattr(page, "path", "") or "/")
        page_signals = _response_signals(
            status,
            getattr(page, "headers", {}) or {},
            body,
            duration_ms=int(getattr(page, "duration_ms", 0) or 0),
            path=path,
        )
        for label, weight in page_signals.items():
            signals[label] = max(signals.get(label, 0), weight)
        for label, weight in _port_mismatch_signals(
            str(getattr(page, "url", "") or "")
        ).items():
            signals[label] = max(signals.get(label, 0), weight)
        duration = int(getattr(page, "duration_ms", 0) or 0)
        if duration > 0:
            durations.append(duration)
        if 200 <= status < 400:
            raw = body.encode("utf-8") if isinstance(body, str) else body
            digest = (
                getattr(page, "sha256", "")
                or hashlib.sha256(raw).hexdigest()
            )
            bodies_by_digest.setdefault(digest, set()).add(path)
            text = (
                body.decode("utf-8", errors="replace")
                if isinstance(body, bytes)
                else str(body or "")
            )
            marker_count = sum(
                1
                for marker in VULNERABILITY_MARKERS
                if marker in text.lower()
            )
            if marker_count >= 4:
                signals[
                    f"vuln_density:markers={marker_count}"
                ] = 25
    catch_all = max(
        (len(paths) for paths in bodies_by_digest.values()),
        default=0,
    )
    if catch_all >= CATCH_ALL_PATHS:
        signals[f"catch_all:identical_body_paths={catch_all}"] = 25
    for paths in _templated_paths(collected):
        if len(paths) >= 3:
            signals[f"templated_response:paths={len(paths)}"] = 20
            break
    if len(durations) >= 2:
        median = int(statistics.median(durations))
        slowest = max(durations)
        if slowest >= max(2000, median * 3) and slowest - median >= 1500:
            signals[
                f"latency_anomaly:median={median}ms/max={slowest}ms"
            ] = 20
    signals.update(
        _infrastructure_signals(
            certificate=(
                certificate
                if certificate is not None
                else getattr(base, "certificate", None)
            ),
            asn=asn if asn is not None else getattr(base, "asn", None),
        )
    )
    return _score(signals)


def _templated_paths(collected: list[Any]) -> list[set[str]]:
    grouped: dict[str, tuple[set[str], set[str]]] = {}
    for page in collected:
        status = int(getattr(page, "status", 0) or 0)
        if not 200 <= status < 400:
            continue
        body = getattr(page, "body", b"") or b""
        text = (
            body.decode("utf-8", errors="replace")
            if isinstance(body, bytes)
            else str(body or "")
        )
        path = str(getattr(page, "path", "") or "/")
        raw_digest = hashlib.sha256(
            body if isinstance(body, bytes) else text.encode("utf-8")
        ).hexdigest()
        template_digest = hashlib.sha256(
            text.lower().replace(path.lower(), "{path}").encode("utf-8")
        ).hexdigest()
        paths, raw_digests = grouped.setdefault(
            template_digest, (set(), set())
        )
        paths.add(path)
        raw_digests.add(raw_digest)
    return [
        paths
        for paths, raw_digests in grouped.values()
        if len(paths) >= 3 and len(raw_digests) > 1
    ]


def quarantine_policy(task: Mapping[str, Any]) -> dict[str, Any]:
    honeypot = (task.get("coverage") or {}).get("honeypot") or {}
    if not honeypot_is_active(task):
        return {"quarantined": False}
    return {
        "quarantined": True,
        "action": "quarantine",
        "request_interval_ms": 1000,
        "max_concurrent_requests": 1,
        "timeout_seconds": 5.0,
        "max_waf_variants": 0,
        "tool_policy": "deny_automatic_exploitation",
        "download_mode": "sandbox_only",
        "manual_review_required": True,
    }


def honeypot_is_active(task: Mapping[str, Any]) -> bool:
    """仅当蜜罐被判定为疑似且未被人工放行时才视为隔离生效。"""
    honeypot = (task.get("coverage") or {}).get("honeypot")
    if not isinstance(honeypot, Mapping):
        return False
    return bool(honeypot.get("suspected")) and honeypot.get("manual_override") != "released"


_OVERRIDE_FIELDS = (
    "manual_override",
    "manual_override_at",
    "manual_override_by",
    "manual_override_note",
    "manual_override_task_id",
)


def merge_honeypot_override(
    current_honeypot: Any,
    incoming_honeypot: Any,
) -> dict[str, Any] | None:
    """把已持久化的人工放行标记叠加到即将写入的蜜罐快照上。"""
    if not isinstance(current_honeypot, dict):
        return dict(incoming_honeypot) if isinstance(incoming_honeypot, dict) else None
    if current_honeypot.get("manual_override") != "released":
        return dict(incoming_honeypot) if isinstance(incoming_honeypot, dict) else current_honeypot
    merged = dict(incoming_honeypot) if isinstance(incoming_honeypot, dict) else dict(current_honeypot)
    for field in _OVERRIDE_FIELDS:
        if field in current_honeypot:
            merged[field] = current_honeypot[field]
    merged["suspected"] = False
    merged["action"] = "allow"
    merged["quarantined_assets"] = []
    return merged


def reserve_quarantine_slot(task_id: str, interval_ms: int = 1000) -> float:
    interval = max(0, int(interval_ms)) / 1000.0
    with _QUARANTINE_LOCK:
        now = time.monotonic()
        last = _QUARANTINE_LAST_SLOT.get(task_id, 0.0)
        wait = max(0.0, (last + interval) - now) if last else 0.0
        _QUARANTINE_LAST_SLOT[task_id] = max(now, last + interval)
    return wait


def quarantine_block(
    task: Mapping[str, Any],
    probe: PlannedProbe,
    *,
    extra_files: list[dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    honeypot = (task.get("coverage") or {}).get("honeypot") or {}
    if not honeypot.get("suspected"):
        return None
    risk = request_risk_signals(probe)
    state_changing = probe.method not in SAFE_METHODS
    if not risk and not state_changing and not extra_files:
        return None
    detail = (
        ", ".join(risk)
        if risk
        else "file_upload"
        if extra_files
        else probe.method
    )
    policy = quarantine_policy(task)
    return {
        "blocked": True,
        "approval_required": False,
        "rule": "honeypot_quarantine",
        "reason": (
            "目标疑似蜜罐，已进入隔离模式：拒绝自动利用与状态变更探针"
            f"（{detail}）；请人工复核目标真实性"
        ),
        "honeypot": {
            "score": int(honeypot.get("score") or 0),
            "signals": list(honeypot.get("signals") or []),
            "download_mode": policy["download_mode"],
            "policy": policy,
        },
    }
