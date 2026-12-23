from dataclasses import replace

import pytest

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app.agent.stage_contract import (
    STAGE_CONTRACTS,
    list_stage_artifacts,
    write_stage_artifact,
)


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


def _task():
    return store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="阶段产物契约测试",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        mode="web",
    )


def test_every_stage_contract_declares_inputs_and_typed_outputs() -> None:
    assert set(STAGE_CONTRACTS) == {
        "recon",
        "analyze",
        "research",
        "validate",
        "verify",
        "report",
    }
    for contract in STAGE_CONTRACTS.values():
        assert contract["inputs"]
        assert contract["outputs"]
        assert all(
            isinstance(expected_type, type)
            for expected_type in contract["outputs"].values()
        )


def test_stage_artifact_is_persisted_and_returned_in_task_detail(
    tmp_path,
    monkeypatch,
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _task()

    artifact = write_stage_artifact(
        task["id"],
        stage_id="recon",
        input_refs=[{"type": "authorized_target", "value": task["target"]}],
        outputs={
            "observations": [],
            "surface_inventory": {"web_asset": task["target"]},
            "coverage_gaps": [],
        },
    )
    detail = store_module.task_detail(task["id"])

    assert artifact["stage_id"] == "recon"
    assert artifact["role_id"] == "recon"
    assert detail is not None
    assert detail["stage_artifacts"][0]["id"] == artifact["id"]
    assert detail["stage_artifacts"][0]["outputs"]["surface_inventory"] == {
        "web_asset": task["target"]
    }


def test_stage_artifact_rejects_missing_or_wrongly_typed_outputs(
    tmp_path,
    monkeypatch,
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _task()

    with pytest.raises(ValueError, match="缺少产物字段"):
        write_stage_artifact(
            task["id"],
            stage_id="recon",
            input_refs=[],
            outputs={"observations": []},
        )
    with pytest.raises(ValueError, match="类型应为 list"):
        write_stage_artifact(
            task["id"],
            stage_id="recon",
            input_refs=[],
            outputs={
                "observations": {},
                "surface_inventory": {},
                "coverage_gaps": [],
            },
        )
    assert list_stage_artifacts(task["id"]) == []


def test_stage_contract_rejects_unknown_stage(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    task = _task()

    with pytest.raises(ValueError, match="未知阶段契约"):
        write_stage_artifact(
            task["id"],
            stage_id="unknown",
            input_refs=[],
            outputs={},
        )


def test_web_flow_emits_linked_stage_artifacts(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    task = _task()

    recon = write_stage_artifact(
        task["id"],
        stage_id="recon",
        input_refs=[{"type": "authorized_target", "value": task["target"]}],
        outputs={
            "observations": [],
            "surface_inventory": {"web_asset": task["target"]},
            "coverage_gaps": [],
        },
    )
    analyze = write_stage_artifact(
        task["id"],
        stage_id="analyze",
        input_refs=[{"type": "stage_artifact", "value": recon["id"]}],
        outputs={
            "candidate_findings": [],
            "hypotheses": [],
            "counter_evidence": [],
        },
    )

    artifacts = list_stage_artifacts(task["id"])

    assert [item["stage_id"] for item in artifacts] == ["recon", "analyze"]
    assert artifacts[1]["input_refs"][0]["value"] == artifacts[0]["id"]
    assert analyze["role_id"] == "vulnerability_analysis"
