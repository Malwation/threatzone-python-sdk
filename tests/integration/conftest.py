"""Pytest fixtures for the fake-backed integration suite.

The ``fake_api``, ``sync_client`` and ``async_client`` fixtures are in ``tests/conftest.py``.
Every test in ``tests/integration/`` gets the integration marker.
"""

from __future__ import annotations

import pytest


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Auto-tag every test under ``tests/integration/`` with the integration marker."""
    del config
    for item in items:
        if "tests/integration/" in str(item.fspath).replace("\\", "/"):
            item.add_marker(pytest.mark.integration)
