"""Phone alerts (ntfy) and Student B's action codes. No test contacts the real ntfy server."""

import io

import pytest
from conftest import KEY, T0

import core
from device_sim import build_message, worked_example


def test_alert_is_simulated_without_a_topic(db, monkeypatch):
    def no_network(*args, **kwargs):
        raise AssertionError("tried to use the network")
    monkeypatch.setattr(core.urllib.request, "urlopen", no_network)
    core.handle_message(db, worked_example(KEY), now=T0 + 1)
    assert db.execute("SELECT channel FROM alerts").fetchone()[0] == "ntfy (simulated)"


def test_alert_is_posted_once_to_the_topic(db, monkeypatch):
    sent = []

    def fake_urlopen(req, timeout):
        sent.append(req)
        return io.BytesIO(b"{}")
    monkeypatch.setenv("NTFY_TOPIC", "test-topic")
    monkeypatch.setattr(core, "NTFY_SERVER", "http://ntfy.test")
    monkeypatch.setattr(core.urllib.request, "urlopen", fake_urlopen)

    core.handle_message(db, worked_example(KEY), now=T0 + 1)
    core.handle_message(db, worked_example(KEY), now=T0 + 5)  # duplicate: no second push

    assert [r.full_url for r in sent] == ["http://ntfy.test/test-topic"]
    assert sent[0].get_method() == "POST"
    assert b"Unauthorized opening" in sent[0].data
    assert db.execute("SELECT channel FROM alerts").fetchone()[0] == "ntfy"


def test_failed_push_still_stores_event_and_alert(db, monkeypatch):
    def broken(*args, **kwargs):
        raise OSError("no internet")
    monkeypatch.setenv("NTFY_TOPIC", "test-topic")
    monkeypatch.setattr(core.urllib.request, "urlopen", broken)
    status, resp = core.handle_message(db, worked_example(KEY), now=T0 + 1)
    assert status == 201 and resp["ack"] is True
    assert db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
    assert db.execute("SELECT channel FROM alerts").fetchone()[0] == "ntfy (failed)"


@pytest.mark.parametrize("code, name", [(0x02, "SOFT_NOTICE"), (0x03, "HEALTH_ALERT")])
def test_new_action_codes_are_accepted(db, code, name):
    msg = build_message(KEY, seq=42, timestamp=T0, event_class=0x08, action=code, confidence=50,
                        flags=0x0001, log_index=17)
    status, _ = core.handle_message(db, msg, now=T0 + 1)
    assert status == 201
    assert db.execute("SELECT action FROM events").fetchone()[0] == name
