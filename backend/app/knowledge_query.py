from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from .agent.team import AGENT_ROLES_BY_ID
from .db import fetch_all
from .fingerprint_engine import match_product_version
from .knowledge_retrieval import (
    confidence_gate,
    rerank as _retrieval_rerank,
    tokenize as _retrieval_tokenize,
)
from .live_sources import query_live_sources


@dataclass(frozen=True, slots=True)
class KnowledgeQuerySpec:
    product: str = ""
    version: str = ""
    cwe: str = ""
    text: str = ""
    limit: int = 5
    include_live: bool = False
    domains: tuple[str, ...] = ()


# 知识域 → 对应 knowledge_items.kind（元数据过滤用）。payload/tool 语料暂缺，留空占位。
_DOMAIN_KINDS: dict[str, set[str]] = {
    "technique": {"playbook", "cwe", "payload"},
    "cve": {"vulnerability", "cwe"},
    "vulnerability": {"vulnerability", "cwe"},
    "validator": {"validator"},
    "rule": {"rule"},
    "payload": {"payload", "playbook"},
    "tool": {"payload", "playbook"},
}

KNOWLEDGE_DOMAINS = frozenset(_DOMAIN_KINDS)

# kind → 对外展示的知识域标签（用于结果解释/调试）
_KIND_DOMAIN: dict[str, str] = {
    "playbook": "technique",
    "cwe": "technique",
    "vulnerability": "cve",
    "rule": "rule",
    "validator": "validator",
    "payload": "payload",
    "tool": "tool",
}

# 轻量同义/跨语言扩展（纠正式检索用，无需 LLM）
_TERM_SYNONYMS: dict[str, tuple[str, ...]] = {
    "sql": ("sqli", "sql injection", "注入"),
    "注入": ("injection", "sqli", "sql"),
    "xss": ("跨站", "cross-site", "script"),
    "跨站": ("xss", "cross-site"),
    "越权": ("idor", "bola", "bfla", "authorization", "访问控制"),
    "idor": ("越权", "bola", "对象级"),
    "bola": ("越权", "idor"),
    "上传": ("upload", "文件上传"),
    "反序列化": ("deserialize", "deserialization"),
    "路径穿越": ("traversal", "directory traversal", "lfi"),
    "穿越": ("traversal", "lfi"),
    "ssrf": ("server-side request", "出站", "回连"),
    "csrf": ("跨站请求", "cross-site request"),
    "认证": ("auth", "authentication", "登录"),
    "弱口令": ("weak password", "弱密码", "default credential"),
    "竞态": ("race", "concurrency", "并发"),
    "命令注入": ("command injection", "rce"),
    "xxe": ("xml external entity", "外部实体"),
    "jwt": ("令牌", "token", "alg=none"),
}


_CJK_STOPWORDS = (
    "怎么办", "如何", "怎么", "怎样", "利用", "测试", "方法", "步骤",
    "帮我", "请", "有没有", "是否", "能否", "哪些", "什么", "的", "了",
    "吗", "呢", "？", "?", "。",
)


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    for chunk in re.split(r"[\s,，;；、/]+", text):
        chunk = chunk.strip()
        if not chunk:
            continue
        segments = [chunk]
        for stopword in _CJK_STOPWORDS:
            segments = [piece for seg in segments for piece in seg.split(stopword)]
        for piece in segments:
            piece = piece.strip()
            if len(piece) >= 2:
                tokens.append(piece)
    # 保序去重
    seen: set[str] = set()
    result: list[str] = []
    for token in tokens:
        if token not in seen:
            seen.add(token)
            result.append(token)
    return result


def _expand_terms(terms: list[str]) -> list[str]:
    expanded = list(terms)
    for term in terms:
        for key, synonyms in _TERM_SYNONYMS.items():
            if key in term or term in key:
                expanded.extend(synonyms)
    seen: set[str] = set()
    result: list[str] = []
    for term in expanded:
        if term and term not in seen:
            seen.add(term)
            result.append(term)
    return result


def route_domains(query: "KnowledgeQuerySpec") -> set[str]:
    """按查询事实做域分类路由（确定性、可审计）。

    - 显式 domains 优先（仅接受已知域）
    - 产品/版本/CWE → cve
    - 方法类措辞 → technique；校验/规则 → validator/rule
    - 载荷/工具类措辞追加 payload/tool（并入 technique，避免空集）
    """

    explicit = [d for d in query.domains if d in KNOWLEDGE_DOMAINS]
    if explicit:
        return set(explicit)
    text = query.text.strip().lower()
    if query.cwe.strip() or query.product.strip() or query.version.strip():
        return {"cve"}
    if any(k in text for k in ("校验", "validator", "required_evidence", "证据完整性", "required")):
        return {"validator"}
    if any(k in text for k in ("规则", "rule", "probe 规则")):
        return {"rule"}
    domains: set[str] = set()
    if any(k in text for k in ("payload", "载荷", "poc", "exploit", "绕过")):
        domains.update({"payload", "technique"})
    if any(k in text for k in ("工具", "命令", "sqlmap", "nmap", "nuclei", "ffuf", "curl", "语法", "tool")):
        domains.update({"tool", "technique"})
    if not domains or any(
        k in text
        for k in (
            "怎么", "如何", "步骤", "方法", "playbook", "流程", "攻击面",
            "测试", "怎么测", "如何测", "how to", "technique",
        )
    ):
        domains.add("technique")
    return domains or {"technique", "cve"}


def _reference_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [
        str(item).strip()[:500]
        for item in value
        if str(item).strip()
    ][:5]


def query_knowledge(role_id: str, query: KnowledgeQuerySpec) -> dict[str, Any]:
    role = AGENT_ROLES_BY_ID.get(role_id)
    if role is None or "query_knowledge" not in role.actions:
        raise ValueError(f"角色 {role_id} 不允许查询知识中枢")
    rows = fetch_all(
        """
        SELECT *
        FROM knowledge_items
        WHERE status = 'active'
        ORDER BY confidence DESC, updated_at DESC
        LIMIT 5000
        """
    )
    cwe = query.cwe.strip().upper()
    product = query.product.strip().lower()
    version = query.version.strip()
    text = query.text.strip().lower()
    base_terms = _tokenize(text)
    domains = route_domains(query)
    explicit_domains = [d for d in query.domains if d in KNOWLEDGE_DOMAINS]
    target_kinds: set[str] = (
        set().union(*[_DOMAIN_KINDS[d] for d in domains]) if domains else set()
    )

    def _score_pass(
        terms: list[str], apply_domain_filter: bool
    ) -> list[tuple[float, dict[str, Any]]]:
        results: list[tuple[float, dict[str, Any]]] = []
        for row in rows:
            kind = row["kind"]
            if apply_domain_filter and target_kinds and kind not in target_kinds:
                continue
            payload = json.loads(row.get("payload_json") or "{}")
            row["payload"] = payload
            cwe_match = bool(cwe and str(row["cwe"]).upper() == cwe)
            searchable = " ".join(
                (
                    str(row.get("title") or ""),
                    str(row.get("summary") or ""),
                    str(row.get("cwe") or ""),
                    str(row.get("product") or ""),
                    json.dumps(payload, ensure_ascii=False),
                )
            ).lower()
            searchable_compact = searchable.replace(" ", "")
            text_hits = [
                term
                for term in terms
                if term in searchable or term.replace(" ", "") in searchable_compact
            ]
            full_text_hit = bool(
                text
                and (text in searchable or text.replace(" ", "") in searchable_compact)
            )
            version_match = (
                match_product_version(product, version, row) if product else None
            )
            product_match = (
                "matched"
                if version_match
                else "not_matched"
                if product and (row.get("product") or payload.get("affected_products"))
                else "unconstrained"
            )
            if cwe and not cwe_match and not text_hits and product_match != "matched":
                continue
            if product and product_match != "matched" and not cwe_match and not text_hits:
                continue
            if not cwe and not product and not full_text_hit and not text_hits:
                continue
            score = float(row.get("confidence") or 0) * 5
            if cwe_match:
                score += 24
            if full_text_hit:
                score += 12
            score += min(4, len(text_hits)) * 3
            if version_match:
                score += 18 * float(version_match["factor"])
            elif product_match == "unconstrained":
                score += 3
            if product_match == "not_matched":
                score -= 8
            if target_kinds and kind in target_kinds:
                score += 12
            if score <= 0:
                continue
            encoded = json.dumps(payload, ensure_ascii=False)
            required_evidence = (
                payload.get("required_evidence")
                or payload.get("evidence")
                or payload.get("check_steps")
                or []
            )
            if not isinstance(required_evidence, list):
                required_evidence = [required_evidence]
            item = {
                "id": row["id"],
                "kind": kind,
                "domain": _KIND_DOMAIN.get(kind, "technique"),
                "score": round(score, 3),
                "external_id": row["external_id"],
                "title": row["title"],
                "summary": str(row["summary"] or "")[:800],
                "severity": row["severity"],
                "cwe": row["cwe"],
                "product": row["product"],
                "version_range": row["version_range"],
                "status": row["status"],
                "version": row["version"],
                "confidence": row["confidence"],
                "source_id": row["source_id"],
                "source_url": row["source_url"],
                "product_match": product_match,
                "version_match": (
                    version_match["version_match"]
                    if version_match
                    else "not_applicable"
                ),
                "match_basis": (
                    version_match["match_basis"] if version_match else []
                ),
                "required_evidence": [
                    str(value).strip()[:500]
                    for value in required_evidence
                    if str(value).strip()
                ][:8],
                "false_positive_notes": _reference_list(
                    payload.get("false_positive_notes")
                ),
                "references": _reference_list(payload.get("references")),
                "payload_excerpt": encoded[:1200] if not required_evidence else "",
            }
            results.append((score, item))
        return results

    scored = _score_pass(base_terms, apply_domain_filter=True)
    corrective = False
    strict_domain = bool(explicit_domains) or bool(cwe) or bool(product) or bool(version)
    if not strict_domain and len(scored) < max(2, min(query.limit, 3)):
        # 纠正式检索：同义/跨语言扩展 + 放宽域过滤，二次召回并融合去重
        corrective = True
        best: dict[str, tuple[float, dict[str, Any]]] = {
            item["id"]: (score, item) for score, item in scored
        }
        for score, item in _score_pass(
            _expand_terms(base_terms), apply_domain_filter=False
        ):
            previous = best.get(item["id"])
            if previous is None or score > previous[0]:
                best[item["id"]] = (score, item)
        scored = list(best.values())
    scored.sort(
        key=lambda entry: (
            entry[0],
            float(entry[1]["confidence"]),
            entry[1]["id"],
        ),
        reverse=True,
    )
    query_terms = _retrieval_tokenize(
        text or " ".join(v for v in (cwe, product, version) if v)
    )
    gate_passed = bool(scored)
    retrieval_confidence = 0.0
    if query_terms and scored:
        ranked = _retrieval_rerank(query_terms, [item for _, item in scored])
        top_retrieval = float(ranked[0].get("retrieval_score") or 0)
        gate_passed = confidence_gate(top_retrieval)
        retrieval_confidence = round(min(1.0, top_retrieval / 24.0), 2)
        selected = ranked[: query.limit]
    else:
        selected = [item for _, item in scored[: query.limit]]
    return {
        "role_id": role_id,
        "query": {
            "product": query.product,
            "version": query.version,
            "cwe": query.cwe,
            "text": query.text,
            "limit": query.limit,
            "domains": sorted(domains),
        },
        "items": selected,
        "corrective": corrective,
        "retrieval": {
            "method": "bm25+field-rerank",
            "confidence": retrieval_confidence,
            "gate_passed": gate_passed,
            "suggest_live": (not gate_passed),
        },
        "matched_count": len(scored),
        "returned_count": len(selected),
    }


async def query_research_knowledge(
    role_id: str,
    query: KnowledgeQuerySpec,
) -> dict[str, Any]:
    result = query_knowledge(role_id, query)
    if not query.include_live:
        return result
    live_query = " ".join(
        value
        for value in (
            query.cwe,
            query.product,
            query.version,
            query.text,
        )
        if value
    )[:200]
    live = await query_live_sources(query=live_query)
    live_results = list(live.get("results") or [])
    result["live_sources"] = {
        "status": live["status"],
        "query": live["query"],
        "normalized_cve": live["normalized_cve"],
        "results": live_results[: query.limit],
        "matched_count": len(live_results),
        "returned_count": min(len(live_results), query.limit),
        "limitations": live["limitations"],
        "runs": [
            {
                "id": run["id"],
                "name": run["name"],
                "status": run["status"],
                "count": run.get("count", 0),
                "error": run.get("error", ""),
                "reason": run.get("reason", ""),
            }
            for run in live.get("runs") or []
        ],
    }
    return result
