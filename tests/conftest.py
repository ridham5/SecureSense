import pytest

import core
from device_sim import test_key

T0 = 1793715725  # fixed test time (2026-11-03 14:22:05 UTC)
KEY = test_key(1)


@pytest.fixture(autouse=True)
def no_real_ntfy(monkeypatch):
    """Tests never message a real phone, even if NTFY_TOPIC is set in this terminal."""
    monkeypatch.delenv("NTFY_TOPIC", raising=False)


@pytest.fixture
def db():
    """Fresh in-memory database with one enrolled device, one owner and one viewer."""
    conn = core.connect(":memory:")
    core.enroll_device(conn, 1, "Room 204 Safe", key_id=1, key=KEY, last_seen=41, last_log_index=16)
    core.add_user(conn, 1, "Owner", 1, "owner")
    core.add_user(conn, 2, "Viewer", 1, "viewer")
    yield conn
    conn.close()
