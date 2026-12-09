from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_agents_md_has_the_contract_section() -> None:
    text = (ROOT / "AGENTS.md").read_text()
    assert "## Public API contract" in text and "agents/rules/public-api-contract.md" in text
    for rule in ("PAC-31", "PAC-32", "PAC-33", "PAC-34", "PAC-35"):
        assert rule in text
    assert "github.com" not in text.lower()


def test_sdist_excludes_agent_files() -> None:
    tomllib = pytest.importorskip("tomllib")
    config = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert {"AGENTS.md", "CLAUDE.md"} <= set(
        config["tool"]["hatch"]["build"]["targets"]["sdist"]["exclude"]
    )
