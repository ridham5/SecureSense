"""FastAPI endpoints (skipped if FastAPI is not installed)."""

import importlib

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from device_sim import test_key, worked_example  # noqa: E402


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURESENSE_DB", str(tmp_path / "api.db"))
    import app
    importlib.reload(app)
    return TestClient(app.app)


def test_post_event_and_list_it(client):
    r = client.post("/api/v1/device/events", content=worked_example(test_key(1)),
                    headers={"Content-Type": "application/octet-stream"})
    assert r.status_code == 201

    r = client.get("/api/v1/devices/1/events", headers={"X-User-Id": "1"})
    assert r.status_code == 200 and len(r.json()) == 1


def test_malformed_body_returns_422(client):
    r = client.post("/api/v1/device/events", content=b"\x00" * 10)
    assert r.status_code == 422


def test_viewer_cannot_authorize(client):
    r = client.post("/api/v1/devices/1/authorizations", json={"action": "open", "minutes": 5},
                    headers={"X-User-Id": "2"})
    assert r.status_code == 403
