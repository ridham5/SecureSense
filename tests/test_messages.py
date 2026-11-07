"""Message validation: each test sends one message through core.handle_message
and checks the HTTP status, the result, and which alert (if any) was raised."""

from conftest import KEY, T0

import core
from device_sim import build_manifest, build_message, feature_summary, test_key, worked_example


def alert_categories(db):
    return [r["category"] for r in db.execute("SELECT category FROM alerts ORDER BY alert_id")]


def event_count(db):
    return db.execute("SELECT COUNT(*) FROM events").fetchone()[0]


def test_valid_event_is_stored_and_alerts(db):
    status, resp = core.handle_message(db, worked_example(KEY), now=T0 + 1)
    assert status == 201
    assert resp["result"] == "stored" and resp["ack"] is True
    assert resp["event_type"] == "UNAUTHORIZED_OPENING"
    assert alert_categories(db) == ["physical"]


def test_duplicate_is_acked_but_not_stored_twice(db):
    msg = worked_example(KEY)
    core.handle_message(db, msg, now=T0 + 1)
    status, resp = core.handle_message(db, msg, now=T0 + 5)
    assert status == 200 and resp["result"] == "duplicate"
    assert event_count(db) == 1
    assert alert_categories(db) == ["physical"]  # no second alert


def test_tampered_payload_is_rejected(db):
    tampered = bytearray(worked_example(KEY))
    tampered[21] = 12  # change the confidence byte, keep the old tag
    status, resp = core.handle_message(db, bytes(tampered), now=T0 + 1)
    assert status == 401 and resp["result"] == "bad_mac"
    assert event_count(db) == 0
    assert alert_categories(db) == ["cyber"]


def test_same_seq_different_content_is_conflict(db):
    core.handle_message(db, worked_example(KEY), now=T0 + 1)
    conflict = build_message(KEY, seq=42, timestamp=T0, event_class=0x03, action=0x01, confidence=12,
                             flags=0x0011, log_index=17,
                             features=feature_summary(door=True, light=True, light_delta_lux=62.5))
    status, resp = core.handle_message(db, conflict, now=T0 + 2)
    assert status == 409 and resp["result"] == "conflict"
    assert alert_categories(db)[-1] == "cyber"


def test_old_message_replayed_is_stale(db):
    core.handle_message(db, worked_example(KEY), now=T0 + 1)
    for s in range(43, 151):  # heartbeats move last_seen past the 64-message window
        core.handle_message(db, build_message(KEY, seq=s, timestamp=T0 + s, msg_type=0x02), now=T0 + s)
    status, resp = core.handle_message(db, worked_example(KEY), now=T0 + 200)
    assert status == 409 and resp["result"] == "stale"


def test_three_stale_messages_raise_replay_alert(db):
    for s in range(42, 50):
        core.handle_message(db, build_message(KEY, seq=s, timestamp=T0 + s, msg_type=0x02), now=T0 + s)
    old = build_message(KEY, seq=10, timestamp=T0, msg_type=0x02)
    for i in range(3):
        core.handle_message(db, old, now=T0 + 100 + i)
    assert alert_categories(db) == ["cyber"]


def test_unknown_device_is_rejected(db):
    msg = build_message(test_key(9), device_id=9, seq=1, timestamp=T0)
    status, resp = core.handle_message(db, msg, now=T0)
    assert status == 403 and resp["result"] == "unknown_device"


def test_revoked_device_is_rejected(db):
    db.execute("UPDATE devices SET status='revoked' WHERE device_id=1")
    status, resp = core.handle_message(db, worked_example(KEY), now=T0)
    assert status == 403 and resp["result"] == "revoked_device"


def test_malformed_lengths_and_version_are_rejected(db):
    msg = worked_example(KEY)
    for raw in (b"", msg[:68], msg + b"\x00", b"\x09" + msg[1:]):
        status, resp = core.handle_message(db, raw, now=T0)
        assert status == 422 and resp["result"] == "malformed"
    assert event_count(db) == 0


def test_queued_event_is_marked_delayed(db):
    late = build_message(KEY, seq=42, timestamp=T0 - 1200, event_class=0x04, action=0x01, confidence=85,
                         flags=0x0001 | 0x0004, log_index=17,
                         features=feature_summary(impact=True, impact_peak_mg=1620))
    status, resp = core.handle_message(db, late, now=T0)
    assert status == 201 and resp["delayed"] is True
    text = db.execute("SELECT text FROM alerts").fetchone()["text"]
    assert text.startswith("Delayed")


def test_uncertain_event_is_logged_without_alert(db):
    unc = build_message(KEY, seq=42, timestamp=T0, event_class=0x08, confidence=55, flags=0x0001, log_index=17)
    status, resp = core.handle_message(db, unc, now=T0)
    assert status == 201 and resp["alert"] is None
    assert alert_categories(db) == []


def test_sensor_fault_raises_health_alert(db):
    fault = build_message(KEY, seq=42, timestamp=T0, event_class=0x07, action=0x01, health=2,
                          flags=0x0021, log_index=17)
    status, _ = core.handle_message(db, fault, now=T0)
    assert status == 201
    assert alert_categories(db) == ["health"]


def test_images_must_match_signed_manifest(db):
    core.handle_message(db, worked_example(KEY), now=T0 + 1)
    images = [f"image {i}".encode() for i in range(5)]
    status, _ = core.handle_message(db, build_manifest(KEY, images, seq=43, timestamp=T0, ref_seq=42), now=T0 + 2)
    assert status == 201

    swapped = images[:4] + [b"swapped image"]
    status, resp = core.upload_images(db, 1, 42, swapped, now=T0 + 3)
    assert status == 409 and resp["result"] == "image_mismatch"

    status, resp = core.upload_images(db, 1, 42, images, now=T0 + 4)
    assert status == 201 and resp["count"] == 5


def test_images_are_purged_after_30_days(db):
    db.execute("INSERT INTO event_images (event_id, file_path, sha256, uploaded_at, delete_after) "
               "VALUES (1, 'img.jpg', '-', ?, ?)", (T0, T0 + core.IMAGE_RETENTION_DAYS * 86400))
    assert core.purge_expired_images(db, now=T0 + 29 * 86400) == 0
    assert core.purge_expired_images(db, now=T0 + 30 * 86400) == 1
