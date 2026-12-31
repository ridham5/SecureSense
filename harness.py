"""Integration test harness (week 9 milestone): packet loss, delayed delivery,
device restart, sensor fault, malformed input, backend outage.

Measures backend-side alert latency, recovery time, and missing/duplicate records.
Network and phone delivery are not included (tested with real ntfy in MCR IV).

Run:  python3 harness.py
"""

import os
import statistics
import tempfile
import time

import core
from device_sim import build_message, feature_summary, test_key

os.environ.pop("NTFY_TOPIC", None)   # always simulate here, so test runs never message a real phone

KEY = test_key(1)
T0 = 1793715725
DB_PATH = os.path.join(tempfile.mkdtemp(), "harness.db")


def fresh(path=DB_PATH):
    db = core.connect(path)
    core.enroll_device(db, 1, "Room 204 Safe", key_id=1, key=KEY, last_seen=0, last_log_index=None)
    return db


def event(seq, log_index, ts=None, event_class=0x03, flags=0x0001, conf=90):
    return build_message(KEY, seq=seq, timestamp=ts or T0 + seq, event_class=event_class, action=0x01,
                         confidence=conf, flags=flags,
                         features=feature_summary(door=True, light=True, light_delta_lux=30), log_index=log_index)


def counts(db):
    sent_events = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    dup = db.execute("SELECT COUNT(*) - COUNT(DISTINCT seq) FROM events").fetchone()[0]
    return sent_events, dup


results = []
latencies = []

# --- 1. Packet loss: ack lost, device retries the same bytes 3 times ---
db = fresh(":memory:")
m = event(1, 1)
first = core.handle_message(db, m, now=T0 + 1)[0]
retries = [core.handle_message(db, m, now=T0 + 2 + i)[0] for i in range(3)]
n, dup = counts(db)
results.append(("Packet loss (ack lost, 3 retries)", f"{first} then {retries}", n == 1 and dup == 0,
                f"{n} event, {dup} duplicates"))

# --- 2. Delayed delivery: queued event arrives 20 min late ---
late = event(2, 2, ts=T0 - 1200, flags=0x0001 | 0x0004)
s, r = core.handle_message(db, late, now=T0)
results.append(("Delayed delivery (20 min, from queue)", s, r["delayed"] and r["alert"] == "physical",
                "stored as delayed, 'Delayed' alert"))

# --- 3. Device restart: counter persisted in NVS, jumps ahead by up to 32 ---
s1 = core.handle_message(db, event(3, 3), now=T0 + 10)[0]
s2, r2 = core.handle_message(db, event(3 + 32, 4), now=T0 + 20)   # persist-ahead jump
gap = db.execute("SELECT COUNT(*) FROM security_anomalies WHERE kind='missing_events'").fetchone()[0]
s3 = core.handle_message(db, event(3, 3), now=T0 + 21)[0]          # pre-restart message re-sent
results.append(("Device restart (seq jumps +32)", f"{s1}, {s2}, old msg {s3}", s2 == 201 and gap == 0 and s3 in (200, 409),
                f"accepted, {gap} false gap alerts"))

# --- 4. Sensor fault message ---
fault = build_message(KEY, seq=36, timestamp=T0 + 30, msg_type=0x01, event_class=0x07, action=0x01,
                      health=2, flags=0x0021, log_index=5)
s, r = core.handle_message(db, fault, now=T0 + 30)
health_alerts = db.execute("SELECT COUNT(*) FROM alerts WHERE category='health'").fetchone()[0]
results.append(("Sensor fault message", s, s == 201 and health_alerts == 1, f"stored, {health_alerts} health alert"))

# --- 5. Malformed input ---
bad = [b"", b"\x00" * 68, b"\x00" * 70, b"\x09" + event(37, 6)[1:]]   # empty, short, long, bad version
codes = [core.handle_message(db, b, now=T0 + 40)[0] for b in bad]
results.append(("Malformed input (4 kinds)", codes, all(c == 422 for c in codes), "all rejected, nothing stored"))

# --- 6. Backend outage: backend down while device queues 20 events, then restarts ---
db.close()
if os.path.exists(DB_PATH):
    os.remove(DB_PATH)
db = fresh(DB_PATH)
for s_ in range(1, 6):                                   # 5 events before the outage
    core.handle_message(db, event(s_, s_), now=T0 + s_)
db.close()                                               # backend goes down
queued = [event(s_, s_, flags=0x0001 | 0x0004) for s_ in range(6, 26)]   # device queues 20
db = core.connect(DB_PATH)                               # backend restarts, same database file
start = time.perf_counter()
statuses = []
for i, m in enumerate(queued):
    if i == 7:                                           # connection drops mid-flush: ack lost
        core.handle_message(db, m, now=T0 + 100)
        statuses.append(core.handle_message(db, m, now=T0 + 101)[0])   # device resends
        continue
    statuses.append(core.handle_message(db, m, now=T0 + 100)[0])
recovery_ms = (time.perf_counter() - start) * 1000
n, dup = counts(db)
outage_alerts = db.execute("SELECT COUNT(*) FROM alerts WHERE delayed_count > 0").fetchone()[0]
summary = db.execute("SELECT text FROM alerts WHERE delayed_count > 0").fetchone()
seqs = [r[0] for r in db.execute("SELECT seq FROM events ORDER BY seq")]
missing = sorted(set(range(1, 26)) - set(seqs))
results.append(("Backend outage (20 queued, drop mid-flush)", f"{statuses.count(201)} stored, {statuses.count(200)} dup ack",
                n == 25 and dup == 0 and not missing and outage_alerts == 1,
                f"{n}/25 events, {len(missing)} missing, {dup} duplicates, {outage_alerts} summary alert"))

# --- Alert latency: receive -> alert recorded (backend only), 200 events ---
db2 = fresh(os.path.join(tempfile.mkdtemp(), "latency.db"))
for s_ in range(1, 201):
    m = event(s_, s_)
    t = time.perf_counter()
    core.handle_message(db2, m, now=T0 + s_)
    latencies.append((time.perf_counter() - t) * 1000)

print(f"{'Scenario':45} {'Responses':30} {'Pass':5} Notes")
for name, resp, ok, note in results:
    print(f"{name:45} {str(resp):30} {'PASS' if ok else 'FAIL':5} {note}")

lat = sorted(latencies)
print("\nMeasurements (backend processing on this machine, SQLite file database):")
print(f"  Alert latency, receive -> alert stored: median {statistics.median(lat):.2f} ms, "
      f"95th pct {lat[int(0.95 * len(lat)) - 1]:.2f} ms, max {lat[-1]:.2f} ms (200 events)")
print(f"  Recovery time after backend outage: {recovery_ms:.1f} ms to store 20 queued events")
print(f"  Missing records after outage: {len(missing)}   Duplicate records: {dup}")
print(f"  Owner alert after outage: \"{summary['text']}\"")
