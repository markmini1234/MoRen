"""KB 工程范式（借鉴 RedAmon）：单一配置真相+优先级、原子写、文件缓存、
安全 HTTP（防内网/SSRF 型抓取）、per-source chunk 契约、版本 pins。
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import socket
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

DEFAULT_KB_CONFIG: dict[str, Any] = {
    "embedder": "intfloat/e5-large-v2",
    "reranker": "BAAI/bge-reranker-base",
    "chunk_max_tokens": 480,
    "top_k": 5,
    "score_threshold": 6.0,
}
_ENV_MAP = {
    "KB_EMBEDDER": "embedder",
    "KB_RERANKER": "reranker",
    "KB_CHUNK_MAX_TOKENS": "chunk_max_tokens",
    "KB_TOP_K": "top_k",
    "KB_SCORE_THRESHOLD": "score_threshold",
}
PINS: dict[str, str] = {
    "embedder": "intfloat/e5-large-v2",
    "reranker": "BAAI/bge-reranker-base",
    "chunk_max_tokens": "480",
}


def _cast(default: Any, raw: str) -> Any:
    if isinstance(default, bool):
        return raw.strip().lower() in {"1", "true", "yes"}
    if isinstance(default, int):
        return int(raw)
    if isinstance(default, float):
        return float(raw)
    return raw


def load_kb_config(
    path: str | Path | None = None, overrides: dict[str, Any] | None = None
) -> dict[str, Any]:
    """优先级：默认 < 文件 < 环境变量 < 显式 overrides。"""
    cfg = dict(DEFAULT_KB_CONFIG)
    candidate = Path(path or os.environ.get("KB_CONFIG_FILE") or "")
    if candidate and candidate.is_file():
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                cfg.update({k: v for k, v in data.items() if k in DEFAULT_KB_CONFIG})
        except (OSError, ValueError):
            pass
    for env, key in _ENV_MAP.items():
        if env in os.environ:
            try:
                cfg[key] = _cast(DEFAULT_KB_CONFIG[key], os.environ[env])
            except ValueError:
                pass
    if overrides:
        cfg.update({k: v for k, v in overrides.items() if k in DEFAULT_KB_CONFIG})
    return cfg


def atomic_write_text(path: str | Path, text: str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    try:
        tmp.chmod(0o600)
    except OSError:
        pass
    os.replace(tmp, target)


def file_cache_fetch(
    url: str,
    cache_dir: str | Path,
    *,
    ttl_seconds: int = 86400,
    fetcher: Callable[[str], str] | None = None,
) -> str:
    """按 url 哈希做文件缓存；命中且未过期直接返回。"""
    cache_root = Path(cache_dir)
    cache_root.mkdir(parents=True, exist_ok=True)
    key = hashlib.sha256(url.encode()).hexdigest()[:24]
    data_path = cache_root / f"{key}.txt"
    meta_path = cache_root / f"{key}.meta.json"
    if data_path.is_file() and meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if float(meta.get("fetched_at", 0)) + ttl_seconds >= _now():
                return data_path.read_text(encoding="utf-8")
        except (OSError, ValueError):
            pass
    text = (fetcher or safe_http_get)(url)
    atomic_write_text(data_path, text)
    atomic_write_text(meta_path, json.dumps({"url": url, "fetched_at": _now()}))
    return text


def _now() -> float:
    import time

    return time.time()


def _host_is_blocked(host: str) -> bool:
    if not host:
        return True
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return True
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return True
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return True
    return False


def safe_http_get(url: str, *, timeout: float = 10.0, max_bytes: int = 2_000_000) -> str:
    """只允许公网 http/https；拒 file/内网/回环/链路本地；限制大小。"""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"只允许 http/https：{parsed.scheme}")
    host = parsed.hostname or ""
    if _host_is_blocked(host):
        raise ValueError(f"拒绝内网/回环/保留地址主机：{host}")
    req = urllib.request.Request(url, headers={"User-Agent": "AIPentest-KB/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("响应超过大小上限")
    return data.decode("utf-8", errors="replace")


def validate_chunk(chunk: dict[str, Any]) -> None:
    """per-source chunk 契约：必须有 chunk_id/content/title/source。"""
    if not isinstance(chunk, dict):
        raise ValueError("chunk 必须是 dict")
    missing = [k for k in ("chunk_id", "content", "title", "source") if not chunk.get(k)]
    if missing:
        raise ValueError(f"chunk 缺少契约字段：{missing}")
