import asyncio

from app.agent import orchestrator as orch
from app.target_contract import domain_contract_slice


def test_codex_parallel_workers_selection() -> None:
    assert [worker["id"] for worker in orch._codex_parallel_workers(True)] == [
        "auth-access",
        "injection-file",
        "browser-xss",
        "logic-sca-ai",
    ]
    assert orch._codex_parallel_workers(False) == []
    assert orch._codex_parallel_workers(0) == []
    assert orch._codex_parallel_workers("off") == []
    assert [
        worker["id"] for worker in orch._codex_parallel_workers(2)
    ] == ["auth-access", "injection-file"]


def test_domain_contract_slice_filters_endpoints_and_hypotheses() -> None:
    contract = {
        "target": "http://localhost:3000",
        "endpoints": [
            {
                "method": "POST",
                "path": "/rest/user/login",
                "params": [],
                "body_fields": [],
                "has_path_param": False,
            },
            {
                "method": "GET",
                "path": "/rest/products/search",
                "params": [],
                "body_fields": [],
                "has_path_param": False,
            },
            {
                "method": "GET",
                "path": "/rest/basket/{id}",
                "params": [],
                "body_fields": [],
                "has_path_param": True,
            },
        ],
        "derived_hypotheses": [
            {"id": "h1", "kind": "idor_bola", "path": "/rest/basket/{id}"},
            {"id": "h2", "kind": "mass_assignment", "path": "/api/Users"},
        ],
        "roles": [],
    }

    auth = domain_contract_slice(contract, ("auth_session", "access_control"))
    auth_paths = [endpoint["path"] for endpoint in auth["endpoints"]]
    assert "/rest/user/login" in auth_paths
    assert "/rest/basket/{id}" in auth_paths
    assert [item["id"] for item in auth["derived_hypotheses"]] == ["h1"]
    assert auth["domains"][0]["id"] == "auth_session"

    injection = domain_contract_slice(contract, ("injection", "file_backup_exposure"))
    assert injection["endpoints"][0]["path"] == "/rest/products/search"

    business = domain_contract_slice(contract, ("business_logic",))
    assert [item["id"] for item in business["derived_hypotheses"]] == ["h2"]


def test_codex_worker_prompt_declares_domain_boundary() -> None:
    worker = orch._codex_parallel_workers(True)[0]
    prompt = orch._codex_worker_prompt(
        "BASE",
        worker,
        {
            "domains": [{"label": "认证与会话", "suggested_next": "测登录绕过"}],
            "endpoints": [{"method": "POST", "path": "/rest/user/login"}],
        },
        ["challenge-a"],
    )
    assert prompt.startswith("BASE")
    assert "并行专职 Worker 任务边界" in prompt
    assert "认证与越权" in prompt
    assert "/rest/user/login" in prompt
    assert "challenge-a" in prompt


def test_run_codex_agent_runs_four_domain_workers_in_parallel(
    tmp_path, monkeypatch
) -> None:
    task = {
        "id": "task_parallel",
        "project_id": "proj",
        "organization_id": "org",
        "target": "http://localhost:3000",
        "scope_snapshot": ["http://localhost:3000"],
        "prompt": "test target",
        "task_config": {
            "codex_parallel_workers": True,
            "codex_timeout_seconds": 60,
        },
    }
    organization = {"id": "org"}
    monkeypatch.setattr(orch, "validate_targets", lambda targets, scopes: targets)
    monkeypatch.setattr(orch, "update_task", lambda *args, **kwargs: None)
    monkeypatch.setattr(orch, "add_event", lambda *args, **kwargs: None)
    monkeypatch.setattr(orch, "get_settings", lambda **kwargs: {})
    monkeypatch.setattr(orch, "resolve_codex_model", lambda name: "")
    monkeypatch.setattr(orch, "list_auth_profiles", lambda **kwargs: [])
    monkeypatch.setattr(orch, "list_fingerprint_observations", lambda **kwargs: [])
    monkeypatch.setattr(
        orch, "resolve_stage_knowledge", lambda **kwargs: {"status": "empty", "items": []}
    )
    monkeypatch.setattr(orch, "render_knowledge_packet", lambda packet: "")
    monkeypatch.setattr(orch, "knowledge_packet_summary", lambda packet: {})
    monkeypatch.setattr(
        orch,
        "pipeline_model_endpoints",
        lambda pipeline: [{"method": "GET", "path": "/rest/user/login"}],
    )
    monkeypatch.setattr(orch, "record_surface_anchors", lambda *args, **kwargs: None)
    monkeypatch.setattr(orch, "add_coverage_entry", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        orch, "_write_domain_surface_coverage", lambda *args, **kwargs: None
    )
    monkeypatch.setattr(orch, "finalize_surface_intents", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        orch, "_list_task_traffic_index", lambda task_id, tool_ids=None: {}
    )
    monkeypatch.setattr(orch, "list_traffic_page", lambda **kwargs: ([], 0))
    monkeypatch.setattr(orch, "list_findings", lambda **kwargs: [])
    monkeypatch.setattr(orch, "list_tool_executions", lambda task_id: [])
    monkeypatch.setattr(
        orch,
        "get_task",
        lambda task_id: {
            "coverage": {
                "target_contract": {
                    "target": "http://localhost:3000",
                    "endpoints": [],
                    "derived_hypotheses": [],
                    "roles": [],
                }
            }
        },
    )
    monkeypatch.setattr(orch, "config", type("C", (), {"data_dir": tmp_path})())

    async def fake_fetch_challenges(target):
        return []

    async def fake_recon_pipeline(task, target, max_requests=0):
        return {"operations": [], "endpoints": []}

    async def fake_collect_identities(client, target, traffic_index, task=None):
        return {}

    monkeypatch.setattr(orch, "_fetch_public_challenges", fake_fetch_challenges)
    monkeypatch.setattr(orch, "run_recon_pipeline", fake_recon_pipeline)
    monkeypatch.setattr(orch, "_agent_collect_identities", fake_collect_identities)

    calls: list[tuple[str, dict[str, object]]] = []

    async def fake_run_codex_agent(prompt, **kwargs):
        calls.append((prompt, kwargs))
        await asyncio.sleep(0.01)
        return {
            "reply": "{}",
            "thread_id": f"thread-{kwargs['mcp_env']['AIPENTEST_WORKER']}",
            "exit_code": 0,
            "timed_out": False,
        }

    monkeypatch.setattr(orch, "run_codex_agent", fake_run_codex_agent)

    asyncio.run(orch.NativeOrchestrator()._run_codex_agent(task, organization, []))

    assert len(calls) == 4
    workers = sorted(
        str(kwargs["mcp_env"]["AIPENTEST_WORKER"]) for _, kwargs in calls
    )
    assert workers == [
        "auth-access",
        "browser-xss",
        "injection-file",
        "logic-sca-ai",
    ]
    for prompt, kwargs in calls:
        assert "并行专职 Worker 任务边界" in prompt
        assert kwargs["mcp_env"]["AIPENTEST_TASK_ID"] == "task_parallel"
        assert kwargs["resume_thread"] is None
        assert kwargs["steering_provider"] is None
        assert str(kwargs["cwd"]).startswith(str(tmp_path))


def test_parallel_worker_timeout_is_governed_and_recovered(
    tmp_path, monkeypatch
) -> None:
    task = {
        "id": "task_parallel_timeout",
        "project_id": "proj",
        "organization_id": "org",
        "target": "http://localhost:3000",
        "scope_snapshot": ["http://localhost:3000"],
        "prompt": "test timeout governance",
        "task_config": {
            "codex_parallel_workers": True,
            "codex_timeout_seconds": 60,
        },
    }
    monkeypatch.setattr(orch, "validate_targets", lambda targets, scopes: targets)
    updated: list[dict[str, object]] = []
    monkeypatch.setattr(
        orch,
        "update_task",
        lambda task_id, **fields: updated.append(fields),
    )
    monkeypatch.setattr(orch, "add_event", lambda *args, **kwargs: None)
    monkeypatch.setattr(orch, "get_settings", lambda **kwargs: {})
    monkeypatch.setattr(orch, "resolve_codex_model", lambda name: "")
    monkeypatch.setattr(orch, "list_auth_profiles", lambda **kwargs: [])
    monkeypatch.setattr(orch, "list_fingerprint_observations", lambda **kwargs: [])
    monkeypatch.setattr(
        orch,
        "resolve_stage_knowledge",
        lambda **kwargs: {"status": "empty", "items": []},
    )
    monkeypatch.setattr(orch, "render_knowledge_packet", lambda packet: "")
    monkeypatch.setattr(orch, "knowledge_packet_summary", lambda packet: {})
    monkeypatch.setattr(
        orch,
        "pipeline_model_endpoints",
        lambda pipeline: [{"method": "GET", "path": "/rest/user/login"}],
    )
    monkeypatch.setattr(orch, "record_surface_anchors", lambda *args, **kwargs: None)
    monkeypatch.setattr(orch, "add_coverage_entry", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        orch, "_write_domain_surface_coverage", lambda *args, **kwargs: None
    )
    monkeypatch.setattr(orch, "finalize_surface_intents", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        orch, "_list_task_traffic_index", lambda task_id, tool_ids=None: {}
    )
    monkeypatch.setattr(orch, "list_traffic_page", lambda **kwargs: ([], 0))
    monkeypatch.setattr(orch, "list_findings", lambda **kwargs: [])
    monkeypatch.setattr(orch, "list_tool_executions", lambda task_id: [])
    monkeypatch.setattr(
        orch,
        "get_task",
        lambda task_id: {
            "coverage": {
                "target_contract": {
                    "target": "http://localhost:3000",
                    "endpoints": [],
                    "derived_hypotheses": [],
                    "roles": [],
                }
            }
        },
    )
    monkeypatch.setattr(orch, "config", type("C", (), {"data_dir": tmp_path})())

    async def fake_fetch_challenges(target):
        return []

    async def fake_recon_pipeline(task, target, max_requests=0):
        return {"operations": [], "endpoints": []}

    async def fake_collect_identities(client, target, traffic_index, task=None):
        return {}

    monkeypatch.setattr(orch, "_fetch_public_challenges", fake_fetch_challenges)
    monkeypatch.setattr(orch, "run_recon_pipeline", fake_recon_pipeline)
    monkeypatch.setattr(orch, "_agent_collect_identities", fake_collect_identities)

    calls: list[tuple[str, dict[str, object]]] = []

    async def fake_run_codex_agent(prompt, **kwargs):
        calls.append((prompt, kwargs))
        worker = str(kwargs["mcp_env"]["AIPENTEST_WORKER"])
        if kwargs.get("resume_thread"):
            return {
                "reply": '{"summary":"已补报","findings":[]}',
                "thread_id": str(kwargs["resume_thread"]),
                "exit_code": 0,
                "timed_out": False,
            }
        if worker == "injection-file":
            return {
                "reply": "",
                "thread_id": f"thread-{worker}",
                "exit_code": -15,
                "timed_out": True,
            }
        return {
            "reply": "{}",
            "thread_id": f"thread-{worker}",
            "exit_code": 0,
            "timed_out": False,
        }

    monkeypatch.setattr(orch, "run_codex_agent", fake_run_codex_agent)
    asyncio.run(
        orch.NativeOrchestrator()._run_codex_agent(task, {"id": "org"}, [])
    )

    assert len(calls) == 5
    recovery_calls = [
        kwargs for _, kwargs in calls if kwargs.get("resume_thread")
    ]
    assert len(recovery_calls) == 1
    assert recovery_calls[0]["timeout_seconds"] == 90
    coverage = updated[-1]["coverage"]
    workers = coverage["parallel_workers"]
    assert len(workers) == 4
    injection = next(item for item in workers if item["id"] == "injection-file")
    assert injection["status"] == "timed_out"
    assert injection["recovery"]["ok"] is True
    assert injection["recovery"]["merged_findings"] == 0
