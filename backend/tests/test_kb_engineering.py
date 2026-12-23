import pytest

from app.kb_engineering import (
    DEFAULT_KB_CONFIG,
    atomic_write_text,
    file_cache_fetch,
    load_kb_config,
    safe_http_get,
    validate_chunk,
)


def test_config_precedence_file_env_override(tmp_path, monkeypatch):
    cfg_file = tmp_path / "kb.json"
    cfg_file.write_text('{"top_k": 9, "embedder": "file-model"}', encoding="utf-8")
    monkeypatch.setenv("KB_TOP_K", "7")
    cfg = load_kb_config(path=cfg_file)
    assert cfg["top_k"] == 7  # env beats file
    assert cfg["embedder"] == "file-model"
    cfg2 = load_kb_config(path=cfg_file, overrides={"top_k": 3})
    assert cfg2["top_k"] == 3  # explicit overrides beat env
    assert cfg["chunk_max_tokens"] == DEFAULT_KB_CONFIG["chunk_max_tokens"]


def test_atomic_write_text(tmp_path):
    p = tmp_path / "sub" / "x.txt"
    atomic_write_text(p, "hello")
    assert p.read_text(encoding="utf-8") == "hello"
    atomic_write_text(p, "world")
    assert p.read_text(encoding="utf-8") == "world"


def test_validate_chunk_contract():
    validate_chunk({"chunk_id": "c1", "content": "x", "title": "t", "source": "nvd"})
    with pytest.raises(ValueError):
        validate_chunk({"chunk_id": "c1", "title": "t"})


def test_safe_http_get_blocks_local_and_file():
    with pytest.raises(ValueError):
        safe_http_get("file:///etc/passwd")
    with pytest.raises(ValueError):
        safe_http_get("http://127.0.0.1:8000/x")
    with pytest.raises(ValueError):
        safe_http_get("http://localhost:8000/x")


def test_file_cache_fetch_caches(tmp_path):
    calls = {"n": 0}

    def fetcher(url):
        calls["n"] += 1
        return "payload-1"

    a = file_cache_fetch("https://example.com/x", tmp_path, ttl_seconds=999, fetcher=fetcher)
    b = file_cache_fetch("https://example.com/x", tmp_path, ttl_seconds=999, fetcher=fetcher)
    assert a == b == "payload-1"
    assert calls["n"] == 1
