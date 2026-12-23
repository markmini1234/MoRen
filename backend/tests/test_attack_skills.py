import asyncio

from app.agent.attack_skills import (
    ATTACK_SKILLS_BY_ID,
    route_and_prompt,
    route_attack_skill,
    skill_prompt,
)
from app.agent.role_agents import run_research_role, run_validation_role


def test_routing_disambiguates_neighbors():
    assert route_attack_skill("测试 JWT alg=none 绕过")["skill_id"] == "jwt"
    assert route_attack_skill("换账号读他人购物车 IDOR BOLA")["skill_id"] == "idor_bola"
    assert route_attack_skill("调 /admin 接口功能级越权 BFLA")["skill_id"] == "bfla"
    assert route_attack_skill("注册提交 role=admin 批量赋值")["skill_id"] == "mass_assignment"
    assert route_attack_skill("{{7*7}} 模板注入 jinja")["skill_id"] == "ssti"
    assert route_attack_skill("评论 $ne 操作符注入 nosql")["skill_id"] == "nosql"
    assert route_attack_skill("并发领券 double spend 竞态")["skill_id"] == "race_condition"


def test_routing_empty_and_single_weak_keyword():
    assert route_attack_skill("")["skill_id"] == ""
    assert route_attack_skill("随便说点什么没有关键词")["skill_id"] == ""
    # 单个泛关键词不足以强注入
    assert route_and_prompt("xss")["skill_id"] == ""


def test_skill_prompt_has_boundaries_and_stop():
    text = skill_prompt("idor_bola")
    assert "边界" in text and "停止条件" in text
    assert "idor_bola" in ATTACK_SKILLS_BY_ID


class _CaptureProvider:
    def __init__(self):
        self.system = ""

    async def _complete_json(self, system_prompt, user_prompt):
        self.system = system_prompt
        return {"plan": [], "notes": "", "verdict": "inconclusive", "reason": "", "cwe": ""}


def test_research_role_injects_routed_skill():
    provider = _CaptureProvider()
    result = asyncio.run(
        run_research_role(
            provider,
            target="http://t",
            observations=["GET /rest/user/login"],
            hypotheses=["测试 JWT alg=none 绕过"],
            gaps=["authentication"],
        )
    )
    assert result["attack_skill"] == "jwt"
    assert "当前攻击技能" in provider.system


def test_validation_role_injects_routed_skill():
    provider = _CaptureProvider()
    result = asyncio.run(
        run_validation_role(
            provider,
            target="http://t",
            finding={"title": "换账号读取他人购物车 IDOR", "endpoint": "GET /rest/basket/2"},
            evidence_summary="customer read basket 2",
        )
    )
    assert result["attack_skill"] == "idor_bola"
    assert "当前攻击技能" in provider.system


def test_imported_new_classes_route():
    assert route_attack_skill("AD Kerberoast 域内提权")["skill_id"] == "active_directory_attack"
    assert route_attack_skill("Linux 本地提权 linpeas SUID")["skill_id"] == "local_privilege_escalation"
    assert route_attack_skill("子域接管 subdomain takeover dangling cname")["skill_id"] == "subdomain_takeover"


def test_no_duplicate_skill_ids_after_import():
    ids = [s.id for s in ATTACK_SKILLS_BY_ID.values()]
    assert len(ids) == len(set(ids))
    # 合并类技能应含社区补充步骤/载荷
    prompt = skill_prompt("idor_bola")
    assert "社区补充步骤" in prompt or "社区载荷示例" in prompt


def test_research_role_injects_coverage_map():
    from app.knowledge_coverage import coverage_line

    assert "知识覆盖" in coverage_line()
    provider = _CaptureProvider()
    asyncio.run(
        run_research_role(
            provider,
            target="http://t",
            observations=[],
            hypotheses=["测试 XSS"],
            gaps=[],
        )
    )
    assert "知识覆盖" in provider.system
    assert "攻击技能" in provider.system
