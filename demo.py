"""MCR III demo: one event through validation, dedup, storage, alerting and ack,
plus the error cases and authorization pending-until-ack.

Run:  python3 demo.py
"""

import os
import struct

import core
from device_sim import build_manifest, build_message, feature_summary, test_key, worked_example

os.environ.pop("NTFY_TOPIC", None)   # always simulate here, so test runs never message a real phone

T0 = 1793715725          # 2026-11-03 14:22:05 UTC (Student C's example time)
KEY = test_key(1)

db = core.connect()
core.enroll_device(db, 1, "Room 204 Safe", key_id=1, key=KEY, last_seen=41, last_log_index=16)
core.add_user(db, 1, "Owner", 1, "owner")
core.add_user(db, 2, "Viewer", 1, "viewer")

rows = []


def run(label, raw, now):
    status, resp = core.handle_message(db, raw, now=now)
    rows.append((label, status, resp.get("result"), resp.get("ack"), resp.get("alert") or "-"))
    return status, resp


print("=== Message bytes (Student C worked example, test key) ===")
msg = worked_example(KEY)
print("body:", msg[:37].hex(" "))
print("tag: ", msg[37:].hex(" "))
print("length:", len(msg))

# 1. Valid event (the one-event path)
run("1 Valid unauthorized opening (seq 42)", msg, T0 + 1)

# 2. Same bytes again (lost ack -> device retries)
run("2 Same message re-sent", msg, T0 + 5)

# 3. Confidence byte changed, tag not recomputed
tampered = bytearray(msg)
tampered[21] = 12                      # confidence is byte 21 of the body (90 -> 12)
run("3 Modified payload, old tag", bytes(tampered), T0 + 6)

# 4. Same seq, different content, valid tag
conflict = build_message(KEY, seq=42, timestamp=T0, event_class=0x03, action=0x01, confidence=12,
                         flags=0x0011, features=feature_summary(door=True, light=True, light_delta_lux=62.5),
                         log_index=17)
run("4 Same seq, altered content, valid tag", conflict, T0 + 7)

# Image manifest for seq 42 (88 bytes, msg_type 0x05), then the 5 images
IMAGES = [f"test image {i} for seq 42".encode() for i in range(5)]
run("4b Image manifest for seq 42 (88 bytes)", build_manifest(KEY, IMAGES, seq=43, timestamp=T0 + 2, ref_seq=42), T0 + 8)
img_ok = core.upload_images(db, 1, 42, IMAGES, now=T0 + 9)
img_bad = core.upload_images(db, 1, 42, IMAGES[:4] + [b"swapped image"], now=T0 + 10)

# Advance the counter with 107 heartbeats (seq 44..150)
for s in range(44, 151):
    core.handle_message(db, build_message(KEY, seq=s, timestamp=T0 + s, msg_type=0x02, log_index=17), now=T0 + s)

# 5. Replay of seq 42 after last_seen = 150
run("5 Old message replayed (last_seen 150)", msg, T0 + 200)

# 6. Unknown device
run("6 Unknown device (id 9)", build_message(test_key(9), device_id=9, seq=1, timestamp=T0), T0 + 201)

# 7. Malformed
run("7 Malformed (68 bytes)", msg[:68], T0 + 202)

# 8. Delayed event from the offline queue (happened 20 min earlier)
late = build_message(KEY, seq=151, timestamp=T0 + 210 - 1200, event_class=0x04, action=0x01,
                     confidence=85, flags=0x0001 | 0x0004,
                     features=feature_summary(impact=True, impact_peak_mg=1620), log_index=18)
run("8 Forced movement from queue, 20 min late", late, T0 + 210)

# 9. Uncertain event -> logged, no alert
unc = build_message(KEY, seq=152, timestamp=T0 + 220, event_class=0x08, action=0x00, confidence=55,
                    flags=0x0001, features=feature_summary(light=True, light_delta_lux=11.0), log_index=19)
run("9 Uncertain event", unc, T0 + 220)

print("\n=== Message results ===")
print(f"{'Case':44} {'HTTP':>4}  {'Result':15} {'Ack':5} Alert")
for label, status, result, ack, alert in rows:
    print(f"{label:44} {status:>4}  {str(result):15} {str(ack):5} {alert}")

print("\n=== Image upload checked against the signed manifest ===")
print("5 matching images   ->", img_ok)
print("1 image swapped     ->", img_bad[0], img_bad[1]["result"], "-", img_bad[1]["detail"])

print("\n=== events table ===")
for r in db.execute("SELECT event_id, seq, event_type, confidence, delayed, device_time, received_at, log_index, has_image FROM events"):
    print(dict(r))

print("\n=== alerts table ===")
for r in db.execute("SELECT alert_id, category, event_id, anomaly_id, text, channel FROM alerts"):
    print(dict(r))

print("\n=== security_anomalies table ===")
for r in db.execute("SELECT kind, seq, detail FROM security_anomalies"):
    print(dict(r))

print("\n=== Authorization: pending until the device acks ===")
now = T0 + 300
s, a = core.create_authorization(db, user_id=1, device_id=1, action="open", minutes=5, now=now)
print("Owner starts 'open' for 5 min  ->", s, a)
print("Status before device ack       ->", core.refresh_status(db, a["auth_id"], now + 1)["status"])
s, r = core.device_ack_authorization(db, 1, a["auth_id"], now=now + 2)
print("Device acks after 2 s          ->", s, r["status"])
print("Status after 5 min             ->", core.refresh_status(db, a["auth_id"], now + 2 + 300)["status"])

s, b = core.create_authorization(db, user_id=1, device_id=1, action="open", minutes=5, now=now + 400)
print("Owner starts 'open', device offline ->", s, b)
print("Status after 11 s, no ack      ->", core.refresh_status(db, b["auth_id"], now + 411)["status"])
s, r = core.device_ack_authorization(db, 1, b["auth_id"], now=now + 420)
print("Late ack at 20 s               ->", s, r)

s, r = core.create_authorization(db, user_id=2, device_id=1, action="open", minutes=5, now=now + 500)
print("Viewer tries to authorize      ->", s, r)

print("\n=== Image retention ===")
db.execute("INSERT INTO event_images (event_id, file_path, sha256, uploaded_at, delete_after) VALUES (1,'img/1_0.jpg','-',?,?)",
           (T0, T0 + core.IMAGE_RETENTION_DAYS * 86400))
print("Purged at day 29:", core.purge_expired_images(db, now=T0 + 29 * 86400))
print("Purged at day 30:", core.purge_expired_images(db, now=T0 + 30 * 86400))
