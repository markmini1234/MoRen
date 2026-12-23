import asyncio

from app.agent.role_agents import (
    RESEARCH_ACTIONS,
    role_system_prompt,
    run_research_role,
    run_validation_role,
)


class FakeProvider:
    def __init__(self, payload):
        self.payload = payload
        self.calls = []

    async def _complete_json(self, system_prompt, user_prompt):
        self.calls.append((system_prompt, user_prompt))
        return self.payload


def test_role_prompt_includes_mission_and_whitelist():
    prompt = role_system_prompt("vulnerability_research", "research", "sql injection login")
    assert "漏洞研究" in prompt
    assert "允许动作" in prompt
    assert "禁止" in prompt
    assert "build_validation_plan" in prompt


def test_research_role_drops_actions_outside_whitelist():
    payload = {
        "plan": [
            {
                "hypothesis": "SQLi in login",
                "domain": "injection",
                "action": "safe_http_probe",
                "method": "post",
                "path": "/rest/user/login",
                "expected_signal": "auth bypass",
                "control": "benign login",
                "priority": "high",
            },
            {
                "hypothesis": "delete everything",
                "action": "state_change",
                "method": "DELETE",
                "path": "/api/Users/1",
            },
        ],
        "notes": "ok",
    }
    provider = FakeProvider(payload)
    result = asyncio.run(
        run_research_role(
            provider,
            target="http://t",
            observations=["POST /rest/user/login"],
            hypotheses=["SQLi"],
            gaps=["injection"],
        )
    )
    assert len(result["plan"]) == 1
    item = result["plan"][0]
    assert item["action"] in RESEARCH_ACTIONS
    assert item["method"] == "POST"
    assert item["path"] == "/rest/user/login"


def test_validation_role_parses_verdict_and_defaults_inconclusive():
    provider = FakeProvider({"verdict": "confirmed", "reason": "token issued", "cwe": "CWE-89"})
    result = asyncio.run(
        run_validation_role(
            provider,
            target="http://t",
            finding={"title": "SQLi login bypass", "endpoint": "POST /rest/user/login"},
            evidence_summary="login returned admin token",
        )
    )
    assert result["verdict"] == "confirmed"
    assert result["cwe"] == "CWE-89"

    provider2 = FakeProvider({"verdict": "maybe"})
    result2 = asyncio.run(
        run_validation_role(
            provider2,
            target="http://t",
            finding={"title": "x", "endpoint": "GET /x"},
            evidence_summary="none",
        )
    )
    assert result2["verdict"] == "inconclusive"
