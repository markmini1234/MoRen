import zipfile
from dataclasses import replace
from pathlib import Path

import pytest

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app.sources import register_source


def configure_temp_database(tmp_path: Path, monkeypatch) -> dict:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()
    organization = store_module.get_organization("org_lab")
    assert organization is not None
    return organization


def test_source_registration_copies_regular_files_and_skips_symlinks(
    tmp_path: Path, monkeypatch
) -> None:
    organization = configure_temp_database(tmp_path, monkeypatch)
    source = tmp_path / "original"
    source.mkdir()
    (source / "app.py").write_text("print('ok')\n", encoding="utf-8")
    (source / "node_modules").mkdir()
    (source / "node_modules" / "ignored.js").write_text("ignored\n", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("must not copy", encoding="utf-8")
    (source / "link.txt").symlink_to(outside)

    record = register_source(
        project_id="proj_default",
        organization=organization,
        name="demo",
        input_path=str(source),
    )

    snapshot = Path(record["snapshot_path"])
    assert (snapshot / "app.py").is_file()
    assert not (snapshot / "link.txt").exists()
    assert not (snapshot / "node_modules").exists()
    assert record["file_count"] == 1
    assert record["skipped_count"] >= 2


def test_zip_slip_is_rejected_without_writing_outside_snapshot(
    tmp_path: Path, monkeypatch
) -> None:
    organization = configure_temp_database(tmp_path, monkeypatch)
    archive = tmp_path / "malicious.zip"
    with zipfile.ZipFile(archive, "w") as zipped:
        zipped.writestr("app.py", "print('safe')\n")
        zipped.writestr("../escape.txt", "escaped")

    with pytest.raises(ValueError, match="目录回溯"):
        register_source(
            project_id="proj_default",
            organization=organization,
            name="malicious",
            input_path=str(archive),
        )

    assert not (Path(organization["workspace_path"]) / "sources" / "escape.txt").exists()
    assert store_module.list_sources(organization["id"]) == []


def test_safe_zip_is_extracted_into_snapshot(tmp_path: Path, monkeypatch) -> None:
    organization = configure_temp_database(tmp_path, monkeypatch)
    archive = tmp_path / "source.zip"
    with zipfile.ZipFile(archive, "w") as zipped:
        zipped.writestr("service/app.py", "print('safe')\n")

    record = register_source(
        project_id="proj_default",
        organization=organization,
        name="zip-source",
        input_path=str(archive),
    )

    assert record["kind"] == "zip"
    assert record["file_count"] == 1
    assert (Path(record["snapshot_path"]) / "service" / "app.py").is_file()
