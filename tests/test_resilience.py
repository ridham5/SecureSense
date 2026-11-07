"""Resilience scenarios from the integration harness: packet loss, device restart,
and a backend outage while the device queues events."""

import pytest

import core
from conftest import KEY, T0
from device_sim import build_message, feature_summary


def event(seq, log_index, flags=0x0001):
    return build_message(KEY, seq=seq, timestamp=T0 + seq, event_class=0x03, action=0x01, confidence=90,
                         flags=flags, log_index=log_index,
                         features=feature_summary(door=True, light=True, light_delta_lux=30))


def fresh(path):
    db = core.connect(path)
    core.enroll_device(db, 1, "Room 204 Safe", key_id=1, key=KEY)
    return db


def test_lost_ack_retries_create_one_event():
    db = fresh(":memory:")
    m = event(1, 1)
    assert core.handle_message(db, m, now=T0 + 1)[0] == 201
    assert [core.handle_message(db, m, now=T0 + 2 + i)[0] for i in range(3)] == [200, 200, 200]
    assert db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1


def test_device_restart_jump_does_not_raise_gap_alert():
    db = fresh(":memory:")
    core.handle_message(db, event(3, 3), now=T0 + 10)
    status, _ = core.handle_message(db, event(3 + 32, 4), now=T0 + 20)  # persist-ahead jump of 32
    assert status == 201
    gaps = db.execute("SELECT COUNT(*) FROM security_anomalies WHERE kind='missing_events'").fetchone()[0]
    assert gaps == 0


def test_backend_outage_recovers_all_events(tmp_path):
    path = str(tmp_path / "outage.db")
    db = fresh(path)
    for s in range(1, 6):
        core.handle_message(db, event(s, s), now=T0 + s)
    db.close()  # backend goes down

    queued = [event(s, s, flags=0x0001 | 0x0004) for s in range(6, 26)]  # device queues 20 events
    db = core.connect(path)  # backend restarts on the same database file
    for i, m in enumerate(queued):
        core.handle_message(db, m, now=T0 + 100)
        if i == 7:  # ack lost mid-flush, device resends
            core.handle_message(db, m, now=T0 + 101)

    seqs = [r[0] for r in db.execute("SELECT seq FROM events ORDER BY seq")]
    assert seqs == list(range(1, 26))  # 25/25 stored, none missing, no duplicates
    summary_alerts = db.execute("SELECT COUNT(*) FROM alerts WHERE delayed_count > 0").fetchone()[0]
    assert summary_alerts == 1  # delayed tamper events grouped into one alert


@pytest.mark.parametrize("n_events", [200])
def test_backend_latency_is_under_10ms(n_events):
    import time
    db = fresh(":memory:")
    times = []
    for s in range(1, n_events + 1):
        start = time.perf_counter()
        core.handle_message(db, event(s, s), now=T0 + s)
        times.append((time.perf_counter() - start) * 1000)
    times.sort()
    assert times[len(times) // 2] < 10  # median well under 10 ms on CI machines
