"""蜜罐识别与隔离策略。

只做响应信号评分、侦察面聚合和自动利用隔离，
不做隐蔽反侦察或规避对抗。
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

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


def assess_response(
    status: int,
    headers: Mapping[str, Any],
    body: Any,
    *,
    duration_ms: int = 0,
) -> HoneypotAssessment:
    return _score(
        _response_signals(
            status,
            headers,
            body,
            duration_ms=duration_ms,
        )
    )


def assess_recon_surface(
    *,
    base: Any | None = None,
    pages: Iterable[Any] = (),
) -> HoneypotAssessment:
    collected = [
        page
        for page in (base, *list(pages))
        if page is not None
    ]
    signals: dict[str, int] = {}
    bodies_by_digest: dict[str, set[str]] = {}
    for page in collected:
        status = int(getattr(page, "status", 0) or 0)
        body = getattr(page, "body", b"") or b""
        page_signals = _response_signals(
            status,
            getattr(page, "headers", {}) or {},
            body,
            duration_ms=int(getattr(page, "duration_ms", 0) or 0),
        )
        for label, weight in page_signals.items():
            signals[label] = max(signals.get(label, 0), weight)
        if 200 <= status < 400:
            raw = body.encode("utf-8") if isinstance(body, str) else body
            digest = (
                getattr(page, "sha256", "")
                or hashlib.sha256(raw).hexdigest()
            )
            path = str(getattr(page, "path", "") or "/")
            bodies_by_digest.setdefault(digest, set()).add(path)
    catch_all = max(
        (len(paths) for paths in bodies_by_digest.values()),
        default=0,
    )
    if catch_all >= CATCH_ALL_PATHS:
        signals[f"catch_all:identical_body_paths={catch_all}"] = 25
    return _score(signals)


def quarantine_block(
    task: Mapping[str, Any],
    probe: PlannedProbe,
) -> dict[str, Any] | None:
    honeypot = (task.get("coverage") or {}).get("honeypot") or {}
    if not honeypot.get("suspected"):
        return None
    risk = request_risk_signals(probe)
    state_changing = probe.method not in SAFE_METHODS
    if not risk and not state_changing:
        return None
    detail = ", ".join(risk) if risk else probe.method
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
        },
    }
