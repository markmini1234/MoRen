from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from .agent.team import AGENT_ROLES_BY_ID
from .db import fetch_all, fetch_one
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

# Nuclei 标签合法字符与工具侧校验保持一致（_execute_nuclei 用同一正则）
_NUCLEI_TAG_RE = re.compile(r"[a-z0-9_-]{1,80}")


def _merge_nuclei_tags(counter: dict[str, int], payload: dict[str, Any]) -> None:
    """从条目 payload 里提取合法 nuclei 标签计数（非法字符丢弃）。"""
    tags = payload.get("nuclei_tags")
    if not isinstance(tags, list):
        return
    for tag in tags:
        normalized = str(tag).strip().lower()
        if _NUCLEI_TAG_RE.fullmatch(normalized):
            counter[normalized] = counter.get(normalized, 0) + 1


def _nuclei_template_tags(cwe: str, product: str, text: str = "") -> list[str]:
    """从已入库 Nuclei 模板按 CWE/产品召回可用标签。

    有界查询（LIMIT 200，仅 source_nuclei），不参与主检索排序，避免影响既有召回。
    """
    if not cwe and not product and not text:
        return []
    counter: dict[str, int] = {}
    try:
        if cwe:
            rows = fetch_all(
                "SELECT payload_json FROM knowledge_items "
                "WHERE status = 'active' AND source_id = 'source_nuclei' "
                "AND cwe = ? LIMIT 200",
                (cwe,),
            )
        elif product:
            pattern = f"%{product}%"
            rows = fetch_all(
                "SELECT payload_json FROM knowledge_items "
                "WHERE status = 'active' AND source_id = 'source_nuclei' "
                "AND (title LIKE ? OR payload_json LIKE ?) LIMIT 200",
                (pattern, pattern),
            )
        else:
            keywords = [term for term in _tokenize(text) if len(term) >= 3][:4]
            if not keywords:
                return []
            clauses = " OR ".join(
                ["title LIKE ? OR payload_json LIKE ?"] * len(keywords)
            )
            params = tuple(
                value for term in keywords for value in (f"%{term}%", f"%{term}%")
            )
            rows = fetch_all(
                "SELECT payload_json FROM knowledge_items "
                "WHERE status = 'active' AND source_id = 'source_nuclei' "
                f"AND ({clauses}) LIMIT 200",
                params,
            )
    except (TypeError, ValueError):
        return []
    for row in rows:
        try:
            payload = json.loads(row.get("payload_json") or "{}")
        except (TypeError, ValueError):
            continue
        _merge_nuclei_tags(counter, payload)
    return [
        tag for tag, _count in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
    ][:8]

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
    references: list[str] = []
    for item in value:
        text = (
            str(item.get("url") or "").strip()
            if isinstance(item, dict)
            else str(item).strip()
        )
        if text:
            references.append(text[:500])
    return references[:8]


_SEARCH_CACHE: dict[str, tuple[int, str, str]] = {}
_FTS_AVAILABLE_CACHE: dict[str, bool] = {}


def _prepared_row(row: dict[str, Any]):
    key = str(row.get("id") or "")
    payload_json = str(row.get("payload_json") or "")
    marker = hash(payload_json)
    cached = _SEARCH_CACHE.get(key)
    if cached is not None and cached[0] == marker:
        return (row, cached[1], cached[2])
    text_l = (
        str(row.get("title") or "")
        + " " + str(row.get("summary") or "")
        + " " + str(row.get("cwe") or "")
        + " " + str(row.get("product") or "")
        + " " + payload_json
    ).lower()
    compact = text_l.replace(" ", "")
    _SEARCH_CACHE[key] = (marker, text_l, compact)
    return (row, text_l, compact)


def _detail_fts_available() -> bool:
    from . import config as config_module

    db_key = str(config_module.config.db_path)
    if db_key in _FTS_AVAILABLE_CACHE:
        return _FTS_AVAILABLE_CACHE[db_key]
    row = fetch_one(
        "SELECT 1 AS present FROM sqlite_master "
        "WHERE type = 'table' AND name = 'knowledge_detail_fts'"
    )
    available = bool(row)
    _FTS_AVAILABLE_CACHE[db_key] = available
    return available


def query_knowledge(role_id: str, query: KnowledgeQuerySpec) -> dict[str, Any]:
    role = AGENT_ROLES_BY_ID.get(role_id)
    if role is None or "query_knowledge" not in role.actions:
        raise ValueError(f"角色 {role_id} 不允许查询知识中枢")
    rows: list[dict[str, Any]] = []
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
    expanded_terms = _expand_terms(base_terms)

    _cols = (
        "id, kind, external_id, title, summary, severity, cwe, product, "
        "version_range, status, version, confidence, source_id, source_url, payload_json"
    )

    def _fetch(kinds, terms):
        text_terms = [term for term in terms[:12] if term.strip()]
        fts_terms = [
            cleaned
            for term in text_terms
            if len(term.strip()) >= 3
            for cleaned in (term.replace('"', " ").strip(),)
            if cleaned
        ]

        def fetch(use_fts: bool):
            clauses = ["status = 'active'"]
            params: list[Any] = []
            if kinds:
                placeholders = ",".join("?" * len(kinds))
                clauses.append(f"kind IN ({placeholders})")
                params.extend(sorted(kinds))

            narrowed: list[str] = []
            if cwe:
                narrowed.append("UPPER(cwe) = ?")
                params.append(cwe)
            if product:
                product_tokens = [
                    token for token in re.split(r"[^a-z0-9]+", product)
                    if len(token) >= 3
                ][:3] or [product]
                per_token = []
                for token in product_tokens:
                    pat = f"%{token}%"
                    per_token.append(
                        "(LOWER(product) LIKE ? OR LOWER(title) LIKE ? OR LOWER(payload_json) LIKE ?)"
                    )
                    params.extend((pat, pat, pat))
                narrowed.append("(" + " AND ".join(per_token) + ")")
                if not text and not cwe:
                    # 产品别名和 affected_products 存在 payload 内，数量很小，
                    # 保留完整版本候选，避免 SQL 预过滤损失别名召回。
                    narrowed.append("kind IN ('vulnerability', 'cwe')")
            if text_terms:
                if use_fts and fts_terms:
                    fts_query = " OR ".join(
                        f'"{term}"' for term in fts_terms
                    )
                    narrowed.append(
                        "rowid IN ("
                        "SELECT rowid FROM knowledge_detail_fts "
                        "WHERE knowledge_detail_fts MATCH ?"
                        ")"
                    )
                    params.append(fts_query)
                    short_terms = [
                        term for term in text_terms if len(term) < 3
                    ]
                    for term in short_terms:
                        pattern = f"%{term}%"
                        narrowed.append(
                            "("
                            "LOWER(title) LIKE ? OR LOWER(summary) LIKE ? "
                            "OR LOWER(product) LIKE ?"
                            ")"
                        )
                        params.extend((pattern, pattern, pattern))
                else:
                    for term in text_terms:
                        pattern = f"%{term}%"
                        narrowed.append(
                            "("
                            "LOWER(title) LIKE ? OR LOWER(summary) LIKE ? OR "
                            "LOWER(product) LIKE ? OR LOWER(payload_json) LIKE ?"
                            ")"
                        )
                        params.extend((pattern, pattern, pattern, pattern))
            if narrowed:
                clauses.append("(" + " OR ".join(narrowed) + ")")
            return fetch_all(
                f"SELECT {_cols} FROM knowledge_items WHERE "
                + " AND ".join(clauses)
                + " ORDER BY confidence DESC, updated_at DESC LIMIT 20000",
                tuple(params),
            )

        if text and fts_terms and _detail_fts_available():
            fast_rows = fetch(use_fts=True)
            if len(fast_rows) >= 20:
                return fast_rows
        return fetch(use_fts=False)

    rows = _fetch(sorted(target_kinds) if target_kinds else None, base_terms)
    prepared_base = [_prepared_row(row) for row in rows]

    def build_item(row: dict[str, Any], payload: dict[str, Any], score: float,
                   version_match: Any, product_match: str) -> dict[str, Any]:
        required_evidence = (
            payload.get("required_evidence")
            or payload.get("evidence")
            or payload.get("check_steps")
            or []
        )
        if not isinstance(required_evidence, list):
            required_evidence = [required_evidence]
        payload_lines: list[str] = []
        payloads = payload.get("payloads")
        if isinstance(payloads, list) and payloads:
            payload_lines.append(
                "载荷: " + " | ".join(str(value)[:200] for value in payloads[:8])
            )
        steps = payload.get("steps") or payload.get("check_steps")
        if isinstance(steps, list) and steps:
            payload_lines.append(
                "步骤: " + " -> ".join(str(value)[:200] for value in steps[:6])
            )
        if not payload_lines:
            payload_lines.append(json.dumps(payload, ensure_ascii=False)[:1000])
        excerpt = "\n".join(payload_lines)[:1200]
        kind = row["kind"]
        return {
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
                version_match["version_match"] if version_match else "not_applicable"
            ),
            "match_basis": version_match["match_basis"] if version_match else [],
            "required_evidence": [
                str(value).strip()[:500]
                for value in required_evidence
                if str(value).strip()
            ][:8],
            "false_positive_notes": _reference_list(payload.get("false_positive_notes")),
            "references": _reference_list(payload.get("references")),
            "payload_excerpt": excerpt,
            "nuclei_tags": [
                str(tag).strip().lower()
                for tag in (payload.get("nuclei_tags") or [])
                if _NUCLEI_TAG_RE.fullmatch(str(tag).strip().lower())
            ][:8],
        }

    def collect(prepared, terms: list[str], apply_filter: bool):
        results: list[tuple[float, dict[str, Any], Any, str]] = []
        for row, searchable, compact in prepared:
            kind = row["kind"]
            if apply_filter and target_kinds and kind not in target_kinds:
                continue
            hits = [t for t in terms if t in searchable or t.replace(" ", "") in compact]
            full_text_hit = bool(
                text and (text in searchable or text.replace(" ", "") in compact)
            )
            cwe_match = bool(cwe and str(row["cwe"]).upper() == cwe)
            if product:
                payload = json.loads(row.get("payload_json") or "{}")
                version_match = match_product_version(
                    product,
                    version,
                    {"payload": payload, "product": row.get("product"),
                     "version_range": row.get("version_range")},
                )
                product_match = (
                    "matched" if version_match
                    else "not_matched"
                    if (row.get("product") or payload.get("affected_products"))
                    else "unconstrained"
                )
            else:
                version_match = None
                product_match = "unconstrained"
            if cwe and not cwe_match and not hits and product_match != "matched":
                continue
            if product and product_match != "matched" and not cwe_match and not hits:
                continue
            if not cwe and not product and not full_text_hit and not hits:
                continue
            score = float(row.get("confidence") or 0) * 5
            if cwe_match:
                score += 24
            if full_text_hit:
                score += 12
            score += min(4, len(hits)) * 3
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
            results.append((score, row, version_match, product_match))
        return results

    candidates = collect(prepared_base, base_terms, True)
    corrective = False
    strict_domain = bool(explicit_domains) or bool(cwe) or bool(product) or bool(version)
    if not strict_domain and len(candidates) < max(2, min(query.limit, 3)):
        corrective = True
        merged: dict[str, tuple[float, dict[str, Any], Any, str]] = {
            row["id"]: (score, row, vm, pm) for score, row, vm, pm in candidates
        }
        prepared_all = [
            _prepared_row(row)
            for row in _fetch(None, expanded_terms)
        ]
        for score, row, vm, pm in collect(prepared_all, expanded_terms, False):
            previous = merged.get(row["id"])
            if previous is None or score > previous[0]:
                merged[row["id"]] = (score, row, vm, pm)
        candidates = list(merged.values())
    candidates.sort(
        key=lambda entry: (
            entry[0],
            float(entry[1].get("confidence") or 0),
            entry[1]["id"],
        ),
        reverse=True,
    )
    if len(candidates) > 240:
        candidates = candidates[:240]
    query_terms = _retrieval_tokenize(
        text or " ".join(v for v in (cwe, product, version) if v)
    )
    gate_passed = bool(candidates)
    retrieval_confidence = 0.0
    if query_terms and candidates:
        lightweight = [
            {
                "id": row["id"],
                "title": row["title"],
                "summary": row["summary"],
                "cwe": row["cwe"],
                "domain": _KIND_DOMAIN.get(row["kind"], "technique"),
                "score": score,
                "confidence": row.get("confidence"),
            }
            for score, row, _vm, _pm in candidates
        ]
        ranked = _retrieval_rerank(query_terms, lightweight)
        top_retrieval = float(ranked[0].get("retrieval_score") or 0)
        gate_passed = confidence_gate(top_retrieval)
        retrieval_confidence = round(min(1.0, top_retrieval / 24.0), 2)
        ordered_ids = [item["id"] for item in ranked[: query.limit]]
    else:
        ordered_ids = [row["id"] for _s, row, _vm, _pm in candidates[: query.limit]]
    by_id = {row["id"]: (score, row, vm, pm) for score, row, vm, pm in candidates}
    selected: list[dict[str, Any]] = []
    for item_id in ordered_ids:
        score, row, vm, pm = by_id[item_id]
        payload = json.loads(row.get("payload_json") or "{}")
        selected.append(build_item(row, payload, score, vm, pm))
    # 知识命中 → Nuclei 标签建议（有界查询，不参与主检索排序）
    nuclei_tag_counter: dict[str, int] = {}
    for item in selected:
        for tag in item.get("nuclei_tags") or []:
            nuclei_tag_counter[tag] = nuclei_tag_counter.get(tag, 0) + 1
    for tag in _nuclei_template_tags(cwe, product, text):
        nuclei_tag_counter.setdefault(tag, 0)
    nuclei_tags = [
        tag
        for tag, _count in sorted(
            nuclei_tag_counter.items(), key=lambda kv: (-kv[1], kv[0])
        )
    ][:8]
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
        "nuclei_tags": nuclei_tags,
        "corrective": corrective,
        "retrieval": {
            "method": "bm25+field-rerank",
            "confidence": retrieval_confidence,
            "gate_passed": gate_passed,
            "suggest_live": (not gate_passed),
        },
        "matched_count": len(candidates),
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
