import os

import pytest

from app.agent.tooling import TOOL_BINARY_ENV


@pytest.fixture(autouse=True)
def isolate_host_toolchain(monkeypatch, tmp_path):
    if "AIPENTEST_TOOLCHAIN_DIR" not in os.environ:
        monkeypatch.setenv(
            "AIPENTEST_TOOLCHAIN_DIR",
            str(tmp_path / "isolated-toolchain"),
        )
    for env_name in TOOL_BINARY_ENV.values():
        monkeypatch.delenv(env_name, raising=False)
    monkeypatch.delenv("AIPENTEST_NUCLEI_TEMPLATES", raising=False)
    monkeypatch.delenv("AIPENTEST_NUCLEI_TAGS", raising=False)
