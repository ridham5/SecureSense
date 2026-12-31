"""SecureSense backend core: validation, dedup, storage, alerting, ack, authorizations.

Plain Python (sqlite3, hmac, struct) so it can be tested without a server.
app.py wraps these functions in FastAPI endpoints.
"""

import hashlib
import hmac
import os
import sqlite3
import struct
import time
import urllib.request

from codes import (ACTIONS, EVENT_TYPES, FLAG_FROM_QUEUE, FLAG_HAS_IMAGE, FLAG_QUEUE_OVERFLOW,
                   FLAG_TIME_SYNCED, HEALTH_EVENTS, MSG_TYPES, READABLE, TAMPER_EVENTS)

BODY_FORMAT = ">BBQBIIBBBBH8sI"
BODY_LEN, TAG_LEN, MSG_LEN = 37, 32, 69
MANIFEST_FORMAT = ">BBQBIIIB32s"   # Student C: image manifest (msg_type 0x05), 56-byte body
MANIFEST_BODY_LEN, MANIFEST_LEN = 56, 88
MSG_IMAGE_MANIFEST = 0x05
CONTEXT = b"SS-MSG-v1"
KNOWN_VERSIONS = {1}
WINDOW = 64                 # recent (seq, hash) pairs kept per device
GAP_LIMIT = 32              # seq jump that raises "missing events"
DELAY_LIMIT_S = 60          # older than this on arrival = delayed report
SUMMARY_WINDOW_S = 60       # delayed tamper alerts within 60 s are grouped
STALE_ALERT_COUNT = 3       # 3+ stale messages in 10 min -> cyber alert
STALE_ALERT_WINDOW_S = 600
AUTH_ACK_TIMEOUT_S = 10     # Option A: no device ack in 10 s -> failed (not held)
AUTH_MAX_MIN = 60
IMAGE_RETENTION_DAYS = 30

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    device_id INTEGER PRIMARY KEY, name TEXT, key_id INTEGER, key BLOB,
    status TEXT DEFAULT 'active', armed INTEGER DEFAULT 1,
    last_seen INTEGER DEFAULT 0, last_log_index INTEGER, last_heard REAL);
CREATE TABLE IF NOT EXISTS users (user_id INTEGER PRIMARY KEY, name TEXT, status TEXT DEFAULT 'active');
CREATE TABLE IF NOT EXISTS user_devices (
    user_id INTEGER REFERENCES users, device_id INTEGER REFERENCES devices,
    role TEXT CHECK (role IN ('owner','viewer')), PRIMARY KEY (user_id, device_id));
CREATE TABLE IF NOT EXISTS received_messages (
    device_id INTEGER REFERENCES devices, seq INTEGER, msg_hash TEXT, msg_type TEXT,
    received_at REAL, PRIMARY KEY (device_id, seq));
CREATE TABLE IF NOT EXISTS events (
    event_id INTEGER PRIMARY KEY, device_id INTEGER REFERENCES devices, seq INTEGER,
    event_type TEXT, action TEXT, confidence REAL, health INTEGER, flags INTEGER,
    evidence_mask INTEGER, impact_peak_mg INTEGER, light_delta_lux REAL,
    device_time REAL, time_synced INTEGER, received_at REAL, delayed INTEGER,
    log_index INTEGER, has_image INTEGER, auth_id INTEGER REFERENCES authorizations,
    owner_note TEXT, UNIQUE (device_id, seq));
CREATE TABLE IF NOT EXISTS event_images (
    image_id INTEGER PRIMARY KEY, event_id INTEGER REFERENCES events, file_path TEXT,
    sha256 TEXT, uploaded_at REAL, delete_after REAL);
CREATE TABLE IF NOT EXISTS image_manifests (
    manifest_id INTEGER PRIMARY KEY, device_id INTEGER REFERENCES devices, seq INTEGER,
    ref_seq INTEGER, event_id INTEGER REFERENCES events, image_count INTEGER, set_hash TEXT,
    received_at REAL, verified INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS security_anomalies (
    anomaly_id INTEGER PRIMARY KEY, device_id INTEGER, kind TEXT, seq INTEGER,
    detail TEXT, detected_at REAL);
CREATE TABLE IF NOT EXISTS alerts (
    alert_id INTEGER PRIMARY KEY, device_id INTEGER REFERENCES devices, category TEXT,
    event_id INTEGER REFERENCES events, anomaly_id INTEGER REFERENCES security_anomalies,
    text TEXT, channel TEXT, sent_at REAL, acknowledged_at REAL, delayed_count INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS authorizations (
    auth_id INTEGER PRIMARY KEY, device_id INTEGER REFERENCES devices,
    user_id INTEGER REFERENCES users, action TEXT CHECK (action IN ('open','move','both')),
    minutes INTEGER, status TEXT, created_at REAL, acked_at REAL, ends_at REAL);
"""


# ---------- setup ----------

def connect(path=":memory:"):
    db = sqlite3.connect(path, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    return db


def enroll_device(db, device_id, name, key_id, key, last_seen=0, last_log_index=None):
    db.execute("INSERT INTO devices (device_id, name, key_id, key, last_seen, last_log_index) "
               "VALUES (?,?,?,?,?,?)", (device_id, name, key_id, key, last_seen, last_log_index))
    db.commit()


def add_user(db, user_id, name, device_id, role):
    db.execute("INSERT OR IGNORE INTO users (user_id, name) VALUES (?,?)", (user_id, name))
    db.execute("INSERT INTO user_devices VALUES (?,?,?)", (user_id, device_id, role))
    db.commit()


# ---------- alerts ----------

NTFY_SERVER = os.environ.get("NTFY_SERVER", "https://ntfy.sh")
LAST_NOTIFY_MS = None   # time of the last ntfy request, for the latency measurement


def default_notifier(text):
    """Send the alert to the owner's phone with ntfy if NTFY_TOPIC is set; otherwise simulate it."""
    global LAST_NOTIFY_MS
    topic = os.environ.get("NTFY_TOPIC")
    if not topic:
        return "ntfy (simulated)"
    req = urllib.request.Request(f"{NTFY_SERVER}/{topic}", data=text.encode(), method="POST",
                                 headers={"Title": "SecureSense alert", "Priority": "high", "Tags": "warning"})
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()
        LAST_NOTIFY_MS = (time.perf_counter() - start) * 1000
        print(f"[ntfy] sent in {LAST_NOTIFY_MS:.0f} ms: {text}")
        return "ntfy"
    except Exception as e:                 # alert is still stored; the owner sees it in the app
        print(f"[ntfy] FAILED: {e}")
        return "ntfy (failed)"


def send_alert(db, device_id, category, text, now, event_id=None, anomaly_id=None,
               notifier=default_notifier, delayed_count=0):
    channel = notifier(text)
    db.execute("INSERT INTO alerts (device_id, category, event_id, anomaly_id, text, channel, sent_at, delayed_count) "
               "VALUES (?,?,?,?,?,?,?,?)", (device_id, category, event_id, anomaly_id, text, channel, now, delayed_count))


def log_anomaly(db, device_id, kind, seq, detail, now):
    cur = db.execute("INSERT INTO security_anomalies (device_id, kind, seq, detail, detected_at) "
                     "VALUES (?,?,?,?,?)", (device_id, kind, seq, detail, now))
    return cur.lastrowid


def reject(db, status, kind, device_id, seq, detail, now, alert=None):
    anomaly_id = log_anomaly(db, device_id, kind, seq, detail, now)
    if alert:
        category, text = alert
        send_alert(db, device_id, category, text, now, anomaly_id=anomaly_id)
    db.commit()
    return status, {"ack": False, "result": kind, "detail": detail, "alert": alert[0] if alert else None}


# ---------- message handling ----------

def handle_message(db, raw, now=None):
    """Run one incoming message through the 7 backend steps. Returns (http_status, response)."""
    now = time.time() if now is None else now

    # 1. Schema (69-byte message, or 88-byte image manifest)
    manifest = None
    if len(raw) == MANIFEST_LEN and raw[1] == MSG_IMAGE_MANIFEST:
        body, tag = raw[:MANIFEST_BODY_LEN], raw[MANIFEST_BODY_LEN:]
        (version, msg_type, device_id, key_id, seq, ts, ref_seq, image_count,
         set_hash) = struct.unpack(MANIFEST_FORMAT, body)
        if version not in KNOWN_VERSIONS or not 1 <= image_count <= 5:
            return reject(db, 422, "malformed", device_id, seq, "manifest field out of range", now)
        manifest = (ref_seq, image_count, set_hash.hex())
    elif len(raw) != MSG_LEN:
        return reject(db, 422, "malformed", None, None, f"length {len(raw)}, expected {MSG_LEN} or {MANIFEST_LEN}", now)
    else:
        body, tag = raw[:BODY_LEN], raw[BODY_LEN:]
        (version, msg_type, device_id, key_id, seq, ts, event_class, action, confidence,
         health, flags, features, log_index) = struct.unpack(BODY_FORMAT, body)
        if (version not in KNOWN_VERSIONS or msg_type not in MSG_TYPES or msg_type == MSG_IMAGE_MANIFEST
                or event_class not in EVENT_TYPES or action not in ACTIONS or confidence > 100):
            return reject(db, 422, "malformed", device_id, seq, "field out of range", now)

    # 2. Device
    dev = db.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
    if dev is None or dev["status"] != "active":
        kind = "unknown_device" if dev is None else "revoked_device"
        return reject(db, 403, kind, device_id, seq, kind.replace("_", " "), now)

    # 3. Tag (constant-time compare)
    if key_id != dev["key_id"]:
        return reject(db, 401, "bad_mac", device_id, seq, "unknown key_id", now,
                      alert=("cyber", f"{dev['name']}: message with unknown key rejected"))
    expected = hmac.new(dev["key"], CONTEXT + body, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, tag):
        return reject(db, 401, "bad_mac", device_id, seq, "HMAC tag does not match", now,
                      alert=("cyber", f"{dev['name']}: tampered message rejected"))

    # 4. Sequence / duplicate
    msg_hash = hashlib.sha256(raw).hexdigest()
    last_seen = dev["last_seen"]
    ack = {"ack": True, "device_id": device_id, "seq": seq}
    if seq <= last_seen:
        prev = None
        if seq > last_seen - WINDOW:
            prev = db.execute("SELECT msg_hash FROM received_messages WHERE device_id=? AND seq=?",
                              (device_id, seq)).fetchone()
        if prev and prev["msg_hash"] == msg_hash:
            return 200, {**ack, "result": "duplicate"}          # retry: ack again, store nothing
        if prev:
            return reject(db, 409, "conflict", device_id, seq, "same seq, different content", now,
                          alert=("cyber", f"{dev['name']}: CRITICAL - conflicting message (possible key compromise)"))
        recent = db.execute("SELECT COUNT(*) FROM security_anomalies WHERE device_id=? AND kind='stale' "
                            "AND detected_at > ?", (device_id, now - STALE_ALERT_WINDOW_S)).fetchone()[0]
        alert = None
        if recent + 1 >= STALE_ALERT_COUNT:
            alert = ("cyber", f"{dev['name']}: repeated old messages (possible replay)")
        return reject(db, 409, "stale", device_id, seq, f"seq {seq} older than last_seen {last_seen}", now, alert)

    # 5. Store
    db.execute("INSERT INTO received_messages VALUES (?,?,?,?,?)",
               (device_id, seq, msg_hash, MSG_TYPES[msg_type], now))
    db.execute("DELETE FROM received_messages WHERE device_id=? AND seq <= ?", (device_id, seq - WINDOW))
    db.execute("UPDATE devices SET last_seen=?, last_heard=? WHERE device_id=?", (seq, now, device_id))

    if seq - last_seen > GAP_LIMIT and last_seen > 0:
        aid = log_anomaly(db, device_id, "missing_events", seq, f"seq jumped {last_seen} -> {seq}", now)
        send_alert(db, device_id, "cyber", f"{dev['name']}: possible missing events", now, anomaly_id=aid)

    if manifest:
        ref_seq, image_count, set_hash = manifest
        ev = db.execute("SELECT event_id, event_type FROM events WHERE device_id=? AND seq=?",
                        (device_id, ref_seq)).fetchone()
        db.execute("INSERT INTO image_manifests (device_id, seq, ref_seq, event_id, image_count, set_hash, received_at) "
                   "VALUES (?,?,?,?,?,?,?)", (device_id, seq, ref_seq, ev["event_id"] if ev else None,
                                              image_count, set_hash, now))
        if ev is None or ev["event_type"] != "UNAUTHORIZED_OPENING":
            log_anomaly(db, device_id, "manifest_mismatch", seq,
                        f"manifest for seq {ref_seq} with no unauthorized opening", now)
        db.commit()
        return 201, {**ack, "result": "manifest stored", "ref_seq": ref_seq}

    if MSG_TYPES[msg_type] not in ("EVENT", "SENSOR_FAULT"):
        db.commit()
        return 200, {**ack, "result": "stored"}

    if dev["last_log_index"] is not None and log_index != dev["last_log_index"] + 1:
        aid = log_anomaly(db, device_id, "missing_events", seq,
                          f"log_index {dev['last_log_index']} -> {log_index}", now)
        send_alert(db, device_id, "cyber", f"{dev['name']}: audit log skipped entries", now, anomaly_id=aid)
    db.execute("UPDATE devices SET last_log_index=? WHERE device_id=?", (log_index, device_id))

    mask, peak, light_dx, _ = struct.unpack(">HHhH", features)
    event_type = EVENT_TYPES[event_class]
    delayed = bool(flags & FLAG_FROM_QUEUE) or (now - ts > DELAY_LIMIT_S)
    cur = db.execute(
        "INSERT INTO events (device_id, seq, event_type, action, confidence, health, flags, evidence_mask, "
        "impact_peak_mg, light_delta_lux, device_time, time_synced, received_at, delayed, log_index, has_image) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (device_id, seq, event_type, ACTIONS[action], confidence / 100, health, flags, mask, peak,
         light_dx / 10, ts, int(bool(flags & FLAG_TIME_SYNCED)), now, int(delayed), log_index,
         int(bool(flags & FLAG_HAS_IMAGE))))
    event_id = cur.lastrowid

    # 6. Alert decision
    name = READABLE[event_type]
    when = time.strftime("%H:%M:%S", time.gmtime(ts))
    prefix = f"Delayed - happened at {when} UTC. " if delayed else ""
    alerted = None
    if event_type in TAMPER_EVENTS and dev["armed"]:
        alerted = "physical"
        recent = None
        if delayed:   # group delayed tamper events from one queue flush into one summary alert
            recent = db.execute("SELECT alert_id, delayed_count FROM alerts WHERE device_id=? AND category='physical' "
                                "AND delayed_count > 0 AND sent_at > ?", (device_id, now - SUMMARY_WINDOW_S)).fetchone()
        if recent:
            n = recent["delayed_count"] + 1
            db.execute("UPDATE alerts SET delayed_count=?, text=? WHERE alert_id=?",
                       (n, f"{dev['name']}: {n} tamper events reported late (device was offline)", recent["alert_id"]))
            alerted = "physical (added to summary)"
        else:
            send_alert(db, device_id, "physical", f"{prefix}{dev['name']}: {name} ({confidence}%)", now,
                       event_id=event_id, delayed_count=1 if delayed else 0)
    elif event_type in HEALTH_EVENTS:
        alerted = "health"
        send_alert(db, device_id, "health", f"{prefix}{dev['name']}: {name}", now, event_id=event_id)
    if flags & FLAG_QUEUE_OVERFLOW:
        send_alert(db, device_id, "health", f"{dev['name']}: offline queue overflowed, events lost", now)

    # 7. Ack
    db.commit()
    return 201, {**ack, "result": "stored", "event_id": event_id, "event_type": event_type,
                 "delayed": delayed, "alert": alerted}


# ---------- permissions ----------

def role_of(db, user_id, device_id):
    row = db.execute("SELECT ud.role FROM user_devices ud JOIN users u USING (user_id) "
                     "WHERE ud.user_id=? AND ud.device_id=? AND u.status='active'",
                     (user_id, device_id)).fetchone()
    return row["role"] if row else None


# What each role may do (MCR III permissions table)
PERMISSIONS = {
    "view_events": {"owner", "viewer"},
    "view_health": {"owner", "viewer"},
    "view_images": {"owner"},
    "arm_disarm": {"owner"},
    "authorize": {"owner"},
    "owner_note": {"owner"},
    "manage_users": {"owner"},
    "revoke_device": {"owner"},
}


def allowed(db, user_id, device_id, permission):
    return role_of(db, user_id, device_id) in PERMISSIONS[permission]


# ---------- authorizations (pending until the device acks) ----------

def refresh_status(db, auth_id, now):
    a = db.execute("SELECT * FROM authorizations WHERE auth_id=?", (auth_id,)).fetchone()
    if a is None:
        return None
    if a["status"] == "pending" and now - a["created_at"] > AUTH_ACK_TIMEOUT_S:
        db.execute("UPDATE authorizations SET status='failed' WHERE auth_id=?", (auth_id,))
    elif a["status"] == "active" and now >= a["ends_at"]:
        db.execute("UPDATE authorizations SET status='expired' WHERE auth_id=?", (auth_id,))
    db.commit()
    return db.execute("SELECT * FROM authorizations WHERE auth_id=?", (auth_id,)).fetchone()


def create_authorization(db, user_id, device_id, action, minutes, now=None):
    now = time.time() if now is None else now
    if not allowed(db, user_id, device_id, "authorize"):
        return 403, {"error": "only the owner can authorize"}
    if action not in ("open", "move", "both") or not 1 <= minutes <= AUTH_MAX_MIN:
        return 422, {"error": "action must be open/move/both, minutes 1-60"}
    cur = db.execute("INSERT INTO authorizations (device_id, user_id, action, minutes, status, created_at) "
                     "VALUES (?,?,?,?, 'pending', ?)", (device_id, user_id, action, minutes, now))
    db.commit()
    # Delivery to the device is still TBD with Students A and C.
    return 201, {"auth_id": cur.lastrowid, "status": "pending"}


def device_ack_authorization(db, device_id, auth_id, now=None):
    now = time.time() if now is None else now
    a = refresh_status(db, auth_id, now)
    if a is None or a["device_id"] != device_id:
        return 404, {"error": "no such authorization"}
    if a["status"] != "pending":
        return 409, {"auth_id": auth_id, "status": a["status"], "error": "not pending (late ack ignored)"}
    ends = now + a["minutes"] * 60
    db.execute("UPDATE authorizations SET status='active', acked_at=?, ends_at=? WHERE auth_id=?",
               (now, ends, auth_id))
    db.commit()
    return 200, {"auth_id": auth_id, "status": "active", "ends_at": ends}


def cancel_authorization(db, user_id, auth_id, now=None):
    now = time.time() if now is None else now
    a = refresh_status(db, auth_id, now)
    if a is None or not allowed(db, user_id, a["device_id"], "authorize"):
        return 403, {"error": "not allowed"}
    if a["status"] in ("pending", "active"):
        db.execute("UPDATE authorizations SET status='cancelled', ends_at=? WHERE auth_id=?", (now, auth_id))
        db.commit()
    return 200, dict(refresh_status(db, auth_id, now))


# ---------- images ----------

def upload_images(db, device_id, ref_seq, images, now=None):
    """Accept the images for one event only if they match its signed manifest.
    set_hash = SHA-256(SHA-256(img1) + ... + SHA-256(imgN)), in capture order (Student C)."""
    now = time.time() if now is None else now
    m = db.execute("SELECT * FROM image_manifests WHERE device_id=? AND ref_seq=? AND event_id IS NOT NULL "
                   "ORDER BY manifest_id DESC", (device_id, ref_seq)).fetchone()
    if m is None:
        return reject(db, 409, "image_mismatch", device_id, ref_seq, "no signed manifest for this event", now)
    hashes = [hashlib.sha256(img).digest() for img in images]
    if len(images) != m["image_count"] or hashlib.sha256(b"".join(hashes)).hexdigest() != m["set_hash"]:
        return reject(db, 409, "image_mismatch", device_id, ref_seq, "images do not match signed manifest", now,
                      alert=("cyber", "Uploaded images did not match the signed manifest"))
    for i, h in enumerate(hashes):
        db.execute("INSERT INTO event_images (event_id, file_path, sha256, uploaded_at, delete_after) "
                   "VALUES (?,?,?,?,?)", (m["event_id"], f"images/{device_id}_{ref_seq}_{i}.jpg", h.hex(),
                                          now, now + IMAGE_RETENTION_DAYS * 86400))
    db.execute("UPDATE image_manifests SET verified=1 WHERE manifest_id=?", (m["manifest_id"],))
    db.commit()
    return 201, {"result": "images stored", "count": len(images)}


def purge_expired_images(db, now=None):
    """Delete image records past their 30-day retention. Returns how many were removed."""
    now = time.time() if now is None else now
    cur = db.execute("DELETE FROM event_images WHERE delete_after <= ?", (now,))
    db.commit()
    return cur.rowcount
