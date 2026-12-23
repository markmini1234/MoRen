"""KB 检索栈升级（零依赖）：BM25 稀疏检索 + 字段重排 + 置信度门控。

设计成可插拔：将来可换真实 embedding(向量)+cross-encoder 重排，接口不变。
- tokenize：ASCII 词 + CJK 连续串及其 bigram（中文无空格也能召回）
- BM25：经典 k1=1.5,b=0.75，idf 平滑
- rerank：BM25 分 + 字段加权（标题/CWE/关键词命中）二次打分
- confidence_gate：top 分是否过阈值（不足则建议回落 live/web）
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any


def tokenize(text: str) -> list[str]:
    text = str(text or "").lower()
    words = re.findall(r"[a-z0-9_]{2,}", text)
    cjk_terms: list[str] = []
    for run in re.findall(r"[\u4e00-\u9fff]+", text):
        cjk_terms.append(run)
        for i in range(len(run) - 1):
            cjk_terms.append(run[i : i + 2])
    return words + cjk_terms


class BM25:
    def __init__(self, docs: list[list[str]], k1: float = 1.5, b: float = 0.75) -> None:
        self.docs = docs
        self.k1 = k1
        self.b = b
        self.n = len(docs)
        self.avgdl = sum(len(d) for d in docs) / max(1, self.n)
        self.df: Counter[str] = Counter()
        for doc in docs:
            for term in set(doc):
                self.df[term] += 1

    def idf(self, term: str) -> float:
        df = self.df.get(term, 0)
        return math.log(1 + (self.n - df + 0.5) / (df + 0.5))

    def score(self, query_terms: list[str], doc_tokens: list[str]) -> float:
        tf = Counter(doc_tokens)
        dl = len(doc_tokens)
        total = 0.0
        for term in set(query_terms):
            f = tf.get(term, 0)
            if not f:
                continue
            total += self.idf(term) * (f * (self.k1 + 1)) / (
                f + self.k1 * (1 - self.b + self.b * dl / max(1, self.avgdl))
            )
        return total


def field_bonus(query_terms: list[str], title: str, cwe: str, keywords: list[str]) -> float:
    """字段重排：标题/CWE/关键词命中的额外加权。"""
    q = set(query_terms)
    title_tokens = set(tokenize(title))
    bonus = 0.0
    bonus += 3.0 * len(q & title_tokens)
    if cwe and cwe.lower() in " ".join(q):
        bonus += 6.0
    for kw in keywords or []:
        kwl = str(kw).lower()
        if kwl and any(kwl in term or term in kwl for term in q if term):
            bonus += 2.0
    return bonus


def confidence_gate(top_score: float, *, threshold: float = 6.0) -> bool:
    """top 分过阈值才算高置信（高置信走本地，否则建议回落 live/web）。"""
    return top_score >= threshold


_DOC_TOKEN_CACHE: dict[str, tuple[str, list[str]]] = {}


def _doc_tokens(c: dict[str, Any]) -> list[str]:
    key = str(c.get("id") or "")
    src = " ".join(
        [
            str(c.get("title") or ""),
            str(c.get("summary") or ""),
            str(c.get("cwe") or ""),
            str(c.get("domain") or ""),
        ]
    )
    cached = _DOC_TOKEN_CACHE.get(key)
    if cached is not None and cached[0] == src:
        return cached[1]
    tokens = tokenize(src)
    _DOC_TOKEN_CACHE[key] = (src, tokens)
    return tokens


def rerank(
    query_terms: list[str],
    candidates: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """对候选做 BM25 + 字段加权的二次排序（返回带 retrieval_score 的候选）。

    结果与直接 tokenize 完全一致；仅缓存每候选的分词以加速重复查询。
    """
    docs = [_doc_tokens(c) for c in candidates]
    bm25 = BM25(docs)
    ranked: list[dict[str, Any]] = []
    for candidate, doc_tokens in zip(candidates, docs):
        bm = bm25.score(query_terms, doc_tokens)
        fb = field_bonus(
            query_terms,
            str(candidate.get("title") or ""),
            str(candidate.get("cwe") or ""),
            list(candidate.get("keywords") or []),
        )
        item = dict(candidate)
        item["retrieval_score"] = round(bm + fb, 3)
        ranked.append(item)
    ranked.sort(
        key=lambda x: (
            float(x.get("retrieval_score") or 0) + float(x.get("score") or 0) * 0.1,
            float(x.get("confidence") or 0),
        ),
        reverse=True,
    )
    return ranked
