from app.agent.scenario import classify_scenario
from app.agent.workflow_router import decide_workflow_route


def test_direct_validation_requires_domain_intent_and_entry() -> None:
    scenario = classify_scenario(
        "验证目标登录接口的 JWT 认证绕过"
    )
    route = decide_workflow_route(
        prompt="验证目标登录接口的 JWT 认证绕过",
        scenario=scenario,
        recon_summary={
            "parameterized_endpoints": [
                {
                    "path": "/login",
                    "params": [{"key": "token", "example": ""}],
                }
            ],
            "discovered_same_origin_paths": ["/login"],
        },
        coverage={},
    )

    assert route["route"] == "direct_validation"
    assert route["skip_analysis"] is True
    assert route["basis"]["explicit_domain"] is True
    assert route["basis"]["verification_intent"] is True


def test_broad_prompt_keeps_analysis_stage() -> None:
    scenario = classify_scenario(
        "对目标做一次全面安全测试"
    )
    route = decide_workflow_route(
        prompt="对目标做一次全面安全测试",
        scenario=scenario,
        recon_summary={
            "parameterized_endpoints": [],
            "discovered_same_origin_paths": [],
        },
        coverage={},
    )

    assert route["route"] == "standard"
    assert route["skip_analysis"] is False
    assert route["basis"]["explicit_domain"] is False


def test_explicit_domain_without_entry_keeps_analysis_stage() -> None:
    scenario = classify_scenario(
        "验证目标 SQL 注入"
    )
    route = decide_workflow_route(
        prompt="验证目标 SQL 注入",
        scenario=scenario,
        recon_summary={
            "parameterized_endpoints": [],
            "discovered_same_origin_paths": ["/"],
        },
        coverage={},
    )

    assert route["route"] == "standard"
    assert route["skip_analysis"] is False
    assert route["basis"]["verification_intent"] is True
    assert route["basis"]["discovered_paths"] == 1


def test_direct_validation_route_is_recorded_in_coverage() -> None:
    from dataclasses import replace

    from app import config as config_module
    from app import db as db_module
    from app import store as store_module

    with __import__("tempfile").TemporaryDirectory() as directory:
        from pathlib import Path

        root = Path(directory)
        test_config = replace(
            config_module.config,
            data_dir=root,
            db_path=root / "test.db",
            workspaces_dir=root / "workspaces",
        )
        db_module.config = test_config
        store_module.config = test_config
        db_module.initialize_database()
        task = store_module.create_task_record(
            project_id="proj_default",
            organization_id="org_lab",
            prompt="验证 JWT 认证绕过",
            target="https://example.com",
            scope_snapshot=["https://example.com"],
        )
        route = decide_workflow_route(
            prompt="验证 JWT 认证绕过",
            scenario=classify_scenario("验证 JWT 认证绕过"),
            recon_summary={
                "parameterized_endpoints": [
                    {"path": "/login", "params": [{"key": "token"}]}
                ],
                "discovered_same_origin_paths": ["/login"],
            },
            coverage={},
        )
        store_module.update_task(
            task["id"],
            coverage={"workflow_route": route},
        )
        detail = store_module.task_detail(task["id"])

    assert detail is not None
    assert detail["coverage"]["workflow_route"]["route"] == (
        "direct_validation"
    )
