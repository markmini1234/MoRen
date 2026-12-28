from dataclasses import replace
from time import sleep

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app.finding_dedupe import canonical_finding_fingerprint, finding_signature


def finding_payload(task_id: str, title: str) -> dict[str, object]:
    return {
        "task_id": task_id,
        "project_id": "proj_default",
        "organization_id": "org_lab",
        "title": title,
        "severity": "high",
        "status": "confirmed",
        "category": "sensitive-exposure",
        "cwe": "CWE-538",
        "cve": "",
        "asset": "http://127.0.0.1:8000/lab/demo",
        "endpoint": "/.env",
        "evidence": {
            "method": "GET",
            "url": "http://127.0.0.1:8000/lab/demo/.env",
            "status": 200,
            "headers": {"content-type": "text/plain"},
            "verification": "verification",
        },
        "impact": "impact",
        "remediation": "remediation",
        "source": "Native Agent",
        "fingerprint": "same-fingerprint",
    }


def test_global_findings_dedupe_while_task_history_is_preserved(tmp_path, monkeypatch) -> None:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()

    first_task = store_module.create_task_record(
        "proj_default",
        "org_lab",
        "first task",
        "http://127.0.0.1:8000/lab/demo",
        ["http://127.0.0.1:8000/lab/demo"],
    )
    store_module.upsert_finding(**finding_payload(first_task["id"], "older result"))
    sleep(0.01)
    second_task = store_module.create_task_record(
        "proj_default",
        "org_lab",
        "second task",
        "http://127.0.0.1:8000/lab/demo",
        ["http://127.0.0.1:8000/lab/demo"],
    )
    store_module.upsert_finding(**finding_payload(second_task["id"], "newer result"))

    deduplicated = store_module.list_findings(deduplicate=True)
    first_history = store_module.list_findings(task_id=first_task["id"])
    second_history = store_module.list_findings(task_id=second_task["id"])

    assert len(deduplicated) == 1
    assert deduplicated[0]["task_id"] == second_task["id"]
    assert deduplicated[0]["title"] == "newer result"
    assert len(first_history) == 1
    assert len(second_history) == 1
    assert store_module.overview()["findings_total"] == 1


def test_signature_normalizes_verb_prefix_and_placeholder_instances() -> None:
    left = finding_signature("注册接口批量赋值提权为管理员", "POST /users/v1/register")
    right = finding_signature("注册批量赋值提权为管理员", "/users/v1/register")
    assert left == right

    left = finding_signature("调试端点泄露全部用户明文口令", "GET /users/v1/_debug")
    right = finding_signature("未授权调试接口泄露明文用户口令", "/users/v1/_debug")
    assert left == right == ("/users/v1/_debug", "access")


def test_canonical_fingerprint_matches_across_sources_and_instances() -> None:
    asset = "http://127.0.0.1:5051"
    titles = [
        "不同身份可复现同一受保护响应",
        "图书详情对象越权(IDOR)读取他人 secret",
        "接口响应直接返回明文凭据",
    ]
    endpoints = [
        "/books/v1/aipentest-object-47b88b",
        "GET /books/v1/{book_title}",
        "/books/v1/1",
    ]
    fingerprints = {
        canonical_finding_fingerprint(asset, title, endpoint)
        for title, endpoint in zip(titles, endpoints)
    }
    assert len(fingerprints) == 1

    # 同一端点上的不同漏洞类型仍保持独立
    sqli = canonical_finding_fingerprint(
        asset, "用户详情路径参数存在 SQL 注入", "GET /users/v1/{username}"
    )
    idor = canonical_finding_fingerprint(
        asset, "用户详情IDOR越权读取", "GET /users/v1/{username}"
    )
    assert sqli != idor

    # 同一标题出现在不同端点时不合并；端口发现按主机端口区分
    register = canonical_finding_fingerprint(asset, "批量赋值导致权限提升", "POST /users/v1/register")
    books = canonical_finding_fingerprint(asset, "批量赋值导致权限提升", "/books/v1")
    assert register != books
    port_a = canonical_finding_fingerprint(asset, "开放端口 5051/tcp（http）", "127.0.0.1:5051/tcp")
    port_b = canonical_finding_fingerprint(asset, "开放端口 8000/tcp（http）", "127.0.0.1:8000/tcp")
    assert port_a != port_b


def test_upsert_same_fingerprint_keeps_confirmed_status_and_highest_severity(
    tmp_path, monkeypatch
) -> None:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()

    task = store_module.create_task_record(
        "proj_default",
        "org_lab",
        "dedupe task",
        "http://127.0.0.1:8000/lab/demo",
        ["http://127.0.0.1:8000/lab/demo"],
    )
    hint = finding_payload(task["id"], "older hint")
    hint.update(
        severity="medium",
        status="needs_review",
        fingerprint="canonical-fingerprint",
        evidence={"verification": "hint"},
    )
    store_module.upsert_finding(**hint)

    confirmed = finding_payload(task["id"], "confirmed result")
    confirmed.update(
        severity="high",
        status="confirmed",
        fingerprint="canonical-fingerprint",
        evidence={
            "method": "GET",
            "url": "http://127.0.0.1:8000/lab/demo/.env",
            "status": 200,
            "headers": {"content-type": "text/plain"},
            "verification": "confirmed",
        },
    )
    merged = store_module.upsert_finding(**confirmed)
    assert merged["status"] == "CONFIRMED"
    assert merged["severity"] == "HIGH"
    assert merged["evidence"]["verification"] == "confirmed"

    retry = finding_payload(task["id"], "later pending retry")
    retry.update(
        severity="low",
        status="needs_review",
        fingerprint="canonical-fingerprint",
        evidence={"verification": "retry"},
    )
    kept = store_module.upsert_finding(**retry)
    assert kept["status"] == "CONFIRMED"
    assert kept["severity"] == "HIGH"
    assert kept["evidence"]["verification"] == "confirmed"
    assert len(store_module.list_findings(task_id=task["id"])) == 1


def test_csrf_scoped_per_endpoint_and_pwd_hash_and_dir_listing_buckets() -> None:
    assert finding_signature(
        "跨站请求伪造 — 跨源 GET 请求可修改用户密码", "/rest/user/change-password"
    ) == ("/rest/user/change-password", "csrf")
    assert finding_signature(
        "跨站请求伪造 — 跨源注册管理员账户无 CSRF 校验", "/api/Users"
    ) == ("/api/users", "csrf")
    assert finding_signature(
        "密码哈希泄露 — 登录 JWT 内嵌完整用户密码哈希", "/rest/user/login"
    ) == ("/rest/user/login", "pwd-hash")
    assert finding_signature(
        "敏感文件目录暴露 — 未认证浏览 FTP 备份与凭据库", "/ftp"
    ) == ("/ftp", "dir-listing")
    asset = "http://localhost:3000"
    assert canonical_finding_fingerprint(
        asset, "跨站请求伪造 — 跨源 GET 请求可修改用户密码", "/rest/user/change-password"
    ) != canonical_finding_fingerprint(
        asset, "跨站请求伪造 — 跨源注册管理员账户无 CSRF 校验", "/api/Users"
    )


def test_generic_differential_title_uses_sqli_evidence_hint() -> None:
    asset = "http://localhost:3000"
    plain = canonical_finding_fingerprint(
        asset, "受控输入导致归一化响应变化", "/rest/products/search"
    )
    hinted = canonical_finding_fingerprint(
        asset,
        "受控输入导致归一化响应变化",
        "/rest/products/search",
        "GET /rest/products/search?q=%25%27+OR+1%3D1+--",
    )
    sqli = canonical_finding_fingerprint(
        asset, "SQL 注入 — 商品搜索 q 参数 UNION 读取任意数据", "/rest/products/search"
    )
    assert hinted == sqli
    assert plain != sqli
