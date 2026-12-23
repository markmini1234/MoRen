from app.agent.scanner import DEFAULT_PROBE_PATHS
from app.agent.scenario import classify_scenario


def test_broad_prompt_keeps_exposure_baseline() -> None:
    profile = classify_scenario("挖漏洞，找高危问题")
    assert profile.id == "exposure"
    assert profile.seed_paths == tuple(DEFAULT_PROBE_PATHS)


def test_exposure_prompt_uses_default_probe_paths() -> None:
    profile = classify_scenario("审计敏感文件暴露、调试接口与 Web 配置风险")
    assert profile.id == "exposure"
    assert profile.seed_paths == tuple(DEFAULT_PROBE_PATHS)
    assert "exposure" in profile.problem_domains


def test_full_scope_prompt_covers_all_domains_without_exposure_seeds() -> None:
    profile = classify_scenario("对目标进行全量渗透测试")
    assert profile.id == "full_scope"
    assert profile.seed_paths == ()
    assert "access_control" in profile.problem_domains
    assert "injection" in profile.problem_domains
    assert "exposure" in profile.problem_domains


def test_js_prompt_routes_to_js_analysis_without_exposure_seeds() -> None:
    profile = classify_scenario("分析前端 JS，提取接口、密钥和 DOM sink")
    assert profile.id == "js_analysis"
    assert profile.seed_paths == ()
    assert "exposure" in profile.problem_domains
    assert "xss" in profile.problem_domains


def test_explicit_injection_prompt_routes_to_injection() -> None:
    profile = classify_scenario("检查参数里的 SQL 注入与命令注入")
    assert profile.id == "injection"
    assert profile.seed_paths == ()


def test_explicit_object_authorization_prompt_routes_to_access_control() -> None:
    profile = classify_scenario("测试越权和 IDOR，检查对象级授权")
    assert profile.id == "access_control"
