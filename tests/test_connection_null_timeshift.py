from __future__ import annotations

from threatzone.types import Connection


def test_connection_parses_a_null_timeshift() -> None:
    connection = Connection.model_validate(
        {
            "id": "c1",
            "protocol": "tcp",
            "destinationIp": "178.62.86.96",
            "destinationPort": 9001,
            "packets": {"sent": 0, "received": 0, "empty": True},
            "timeshiftMs": None,
            "timeshiftSeconds": None,
        }
    )

    assert connection.timeshift_ms is None
    assert connection.timeshift_seconds is None
