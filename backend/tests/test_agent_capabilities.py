import json
from dataclasses import replace

from app import agent_capabilities as capability_module
from app import config as config_module
from app import db as db_module
from app import store as store_module


def _configure(tmp_path, monkeypatch):
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()


def test_builtin_capabilities_seed_with_provenance_and_content(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)

    catalog = capability_module.list_agent_capabilities()
    skills = [item for item in catalog["items"] if item["kind"] == "skill"]
    prompts = [item for item in catalog["items"] if item["kind"] == "prompt"]

    assert len(catalog["sources"]) == 20
    assert len(skills) == 218
    assert len(prompts) >= 16
    executable_skills = [
        item
        for item in skills
        if (item.get("content") or {}).get("execution_support") == "executable"
    ]
    assert catalog["counts"]["skill"]["enabled"] == len(executable_skills)
    assert len(executable_skills) < len(skills)
    assert catalog["counts"]["prompt"]["enabled"] == len(prompts)

    source_trace = next(
        item for item in skills if item["id"] == "skill-source-trace"
    )
    assert "Shannon" in source_trace["source_names"]
    assert source_trace["content"]["steps"]
    assert source_trace["content"]["required_evidence"]
    assert source_trace["source_urls"][0].startswith("https://github.com/")

    hack_skills = [
        item for item in skills if item["source_names"] == ["Hack Skills"]
    ]
    assert len(hack_skills) == 103
    assert all(item["license"] == "MIT" for item in hack_skills)
    assert all(
        item["enabled"] == (item["content"]["execution_support"] == "executable")
        for item in hack_skills
    )
    assert all(item["content"]["steps"] for item in hack_skills)
    assert all(
        item["content"]["markdown_path"].startswith(
            "third_party/hack-skills/skills/"
        )
        for item in hack_skills
    )
    assert all("b10dc8f87bfa323278bceb0260093ffbf819bf3b" in item["source_urls"][0] for item in hack_skills)

    master = next(item for item in hack_skills if item["id"] == "skill-hack-hack")
    assert master["category"] == "侦察与方法论"
    assert master["content"]["priority"] == 45

    recon_skills = [
        item for item in skills if item["source_names"] == ["Recon Skills"]
    ]
    assert len(recon_skills) == 89
    assert all(item["license"] == "MIT" for item in recon_skills)
    assert all(
        item["enabled"] == (item["content"]["execution_support"] == "executable")
        for item in recon_skills
    )
    assert all(item["content"]["steps"] for item in recon_skills)
    assert all(
        item["content"]["markdown_path"].startswith(
            "third_party/recon-skills/redteam/"
        )
        for item in recon_skills
    )
    assert all(
        "fd7e2e8105e8c83c5a3820bfd67082a754a69ac0" in item["source_urls"][0]
        for item in recon_skills
    )
    assert any(
        item["id"] == "skill-recon-hunt-mcp-security"
        for item in recon_skills
    )

    artex_skills = [
        item for item in skills if item["source_names"] == ["BaaRai/ARTEX"]
    ]
    assert len(artex_skills) == 6
    assert {item["id"] for item in artex_skills} == {
        "skill-artex-ai-app-security",
        "skill-artex-codeaudit",
        "skill-artex-finding-evidence",
        "skill-artex-nuclei-triage",
        "skill-artex-patch-recovery",
        "skill-artex-third-party-review",
    }
    assert all(item["license"] == "AGPL-3.0" for item in artex_skills)
    assert all(item["enabled"] for item in artex_skills)
    assert all(item["content"]["upstream"]["commit"] == (
        "5265fc1619dff6dcbe8ad6b77ba5f582534f7101"
    ) for item in artex_skills)
    assert all(
        item["content"]["upstream"]["source_url"].startswith(
            "https://github.com/BaaRai/ARTEX/blob/"
        )
        for item in artex_skills
    )
    assert all(
        "5265fc1619dff6dcbe8ad6b77ba5f582534f7101" in item["source_urls"][0]
        for item in artex_skills
    )


def test_capability_search_and_disable_control_agent_context(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)

    found = capability_module.list_agent_capabilities(
        kind="prompt",
        query="提示词注入",
    )
    assert any(item["id"] == "prompt-ai-security-tester" for item in found["items"])

    disabled = capability_module.set_agent_capability_enabled(
        "skill-source-trace",
        enabled=False,
    )
    assert disabled is not None
    assert disabled["enabled"] is False
    assert "vulnerability_research" in disabled["roles"]

    context = capability_module.build_agent_capability_context(
        role_id="vulnerability_research",
        stage_id="research",
        mode="source",
        context_text="源码 source sink 数据流 SQL 注入 audit",
    )
    ids = [item["id"] for item in context["items"]]
    assert "skill-source-trace" not in ids
    assert any(item["kind"] == "skill" for item in context["items"])
    assert any(item["kind"] == "prompt" for item in context["items"])

    enabled = capability_module.set_agent_capability_enabled(
        "skill-source-trace",
        enabled=True,
    )
    assert enabled is not None
    assert enabled["enabled"] is True


def test_hack_skills_are_selected_by_task_context(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)

    context = capability_module.build_agent_capability_context(
        role_id="vulnerability_research",
        stage_id="research",
        mode="web",
        context_text=(
            "检查 API 的 JWT 令牌、OAuth 登录、认证绕过和对象越权问题，"
            "只做授权范围内的最小验证。"
        ),
    )

    jwt_skill = next(
        item
        for item in context["items"]
        if item["id"]
        in {
            "skill-hack-api-auth-and-jwt-abuse",
            "skill-hack-jwt-oauth-token-attacks",
        }
    )
    assert jwt_skill["kind"] == "skill"
    assert jwt_skill["steps"]
    assert jwt_skill["guide_excerpt"]
    assert any(
        term in jwt_skill["guide_excerpt"].lower()
        for term in ("jwt", "token")
    )


def test_hack_skill_reseed_preserves_operator_toggle(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)
    capability_id = "skill-hack-jwt-oauth-token-attacks"

    disabled = capability_module.set_agent_capability_enabled(
        capability_id,
        enabled=False,
    )
    assert disabled is not None
    assert disabled["enabled"] is False

    db_module.initialize_database()

    catalog = capability_module.list_agent_capabilities(query="jwt-oauth-token-attacks")
    item = next(entry for entry in catalog["items"] if entry["id"] == capability_id)
    assert item["enabled"] is False


def test_recon_skill_is_selected_for_mcp_context(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)

    context = capability_module.build_agent_capability_context(
        role_id="recon",
        stage_id="recon",
        mode="web",
        context_text="评估 MCP StdioTransport、工具 schema 校验绕过和 MCP 服务器认证",
    )

    mcp_skill = next(
        item
        for item in context["items"]
        if item["id"] == "skill-recon-hunt-mcp-security"
    )
    assert mcp_skill["kind"] == "skill"
    assert mcp_skill["steps"]
    assert mcp_skill["guide_excerpt"]
    assert "mcp" in mcp_skill["guide_excerpt"].lower()


def test_artex_adapted_skills_follow_task_context(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)
    cases = {
        "codeaudit": {
            "mode": "source",
            "context": "源码审计需要入口清单、共享防御、跨文件 sink 数据流和全仓调用者同形回归",
            "expected": "skill-artex-codeaudit",
        },
        "finding-evidence": {
            "mode": "web",
            "context": "发现证据需要绑定真实 traffic、verification、复核和误报处理",
            "expected": "skill-artex-finding-evidence",
        },
        "ai-app-security": {
            "mode": "web",
            "context": "检查 LLM RAG MCP 的提示注入、知识库跨租户、工具调用和 canary 回连",
            "expected": "skill-artex-ai-app-security",
        },
        "nuclei-scan": {
            "mode": "web",
            "context": "Nuclei 模板命中只是线索，需要 triage、独立复现和范围核对",
            "expected": "skill-artex-nuclei-triage",
        },
        "patch-diff": {
            "mode": "source",
            "context": "对修复前后的补丁差异做 n-day 根因分析并检查残留调用点",
            "expected": "skill-artex-patch-recovery",
        },
        "third-party-code-review": {
            "mode": "web",
            "context": "运行第三方依赖下载前检查哈希、安装行为、供应链和外部连接",
            "expected": "skill-artex-third-party-review",
        },
    }

    for name, case in cases.items():
        selected = capability_module.build_agent_capability_context(
            role_id="vulnerability_research",
            stage_id="research",
            mode=case["mode"],
            context_text=case["context"],
        )
        assert case["expected"] in {
            item["id"] for item in selected["items"]
        }, f"BaaRai/ARTEX adapted skill {name} was not selected"


def test_capability_context_is_scoped_by_role_stage_and_budget(
    tmp_path,
    monkeypatch,
):
    _configure(tmp_path, monkeypatch)

    catalog = capability_module.list_agent_capabilities()
    authz = next(
        item
        for item in catalog["items"]
        if item["id"] == "skill-authz-idor"
    )
    assert "vulnerability_research" in authz["roles"]
    assert "research" in authz["stages"]

    context = capability_module.build_agent_capability_context(
        role_id="vulnerability_research",
        stage_id="research",
        mode="web",
        context_text="验证对象越权、JWT 和认证边界",
        max_chars=4000,
    )

    assert context["role_id"] == "vulnerability_research"
    assert context["stage_id"] == "research"
    assert context["items"]
    assert "prompt-root-orchestrator" not in {
        item["id"] for item in context["items"]
    }
    assert all(
        "role:vulnerability_research" in item["selection_reasons"]
        for item in context["items"]
    )
    serialized = json.dumps(
        context,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    assert len(serialized) <= 4000
    assert context["omitted_count"] >= 1

    wrong_stage = capability_module.build_agent_capability_context(
        role_id="vulnerability_research",
        stage_id="recon",
        mode="web",
        context_text="验证对象越权、JWT 和认证边界",
    )
    assert wrong_stage["items"] == []


def test_manual_capability_scope_survives_builtin_reseed(
    tmp_path,
    monkeypatch,
):
    _configure(tmp_path, monkeypatch)

    with db_module.transaction() as connection:
        connection.execute(
            """
            UPDATE agent_capability_scopes
            SET assignment_source = 'manual', priority = 7
            WHERE capability_id = 'skill-authz-idor'
              AND role_id = 'vulnerability_research'
              AND stage_id = 'research'
            """
        )

    db_module.initialize_database()
    scope = db_module.fetch_one(
        """
        SELECT assignment_source, priority
        FROM agent_capability_scopes
        WHERE capability_id = 'skill-authz-idor'
          AND role_id = 'vulnerability_research'
          AND stage_id = 'research'
        """
    )

    assert scope == {"assignment_source": "manual", "priority": 7}


def test_reporter_does_not_receive_research_attack_methods(
    tmp_path,
    monkeypatch,
):
    _configure(tmp_path, monkeypatch)

    context = capability_module.build_agent_capability_context(
        role_id="finding_reporter",
        stage_id="report",
        mode="web",
        context_text="把 SQL 注入证据写成带修复建议和复测步骤的报告",
    )
    selected_ids = {item["id"] for item in context["items"]}

    assert "prompt-evidence-report" in selected_ids
    assert "skill-web-injection" not in selected_ids
    assert "prompt-injection-specialist" not in selected_ids
