from app.knowledge_retrieval import (
    BM25,
    confidence_gate,
    field_bonus,
    rerank,
    tokenize,
)


def test_tokenize_cjk_and_ascii():
    toks = tokenize("反射型XSS 怎么测")
    assert "xss" in toks
    assert "反射型" in toks or "反射" in toks


def test_bm25_prefers_matching_doc():
    docs = [tokenize("SQL injection union select"), tokenize("unrelated cooking recipe")]
    bm = BM25(docs)
    q = tokenize("sql union")
    assert bm.score(q, docs[0]) > bm.score(q, docs[1])


def test_rerank_and_gate():
    cands = [
        {"id": "a", "title": "SSRF 出站探测", "summary": "出站", "cwe": "CWE-918", "domain": "payload", "score": 20, "confidence": 0.7},
        {"id": "b", "title": "无关条目", "summary": "别的", "cwe": "", "domain": "technique", "score": 5, "confidence": 0.3},
    ]
    ranked = rerank(tokenize("SSRF 出站"), cands)
    assert ranked[0]["id"] == "a"
    assert ranked[0]["retrieval_score"] > ranked[1]["retrieval_score"]
    assert confidence_gate(ranked[0]["retrieval_score"]) is True
    assert confidence_gate(0.1) is False
    assert field_bonus(tokenize("sql"), "SQL 注入", "CWE-89", []) > 0
