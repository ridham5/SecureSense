# SecureSense: Backend for an IoT Tamper-Detection System

![CI](https://github.com/ridham5/SecureSense/actions/workflows/ci.yml/badge.svg)

SecureSense is a low-cost ESP32-S3 device that sits inside a safe, locker or cabinet and detects
openings, forced movement and tampering. This repository is the **backend**: it receives signed
binary messages from the device, rejects anything forged, replayed or malformed, stores events,
and decides when to alert the owner.

Built by a team of four as our Computer Engineering capstone at Toronto Metropolitan University (2026–27).
**My role: backend, owner access, alerting and resilience testing.**

## Highlights

- **8-step validation pipeline** for 69-byte HMAC-SHA256 signed device messages: schema, device
  registry, constant-time MAC check, sequence/replay window, idempotent duplicate handling,
  storage, alert decision, ack
- **Replay and tamper protection**: tampered payloads (401), replays and same-seq conflicts (409),
  unknown or revoked devices (403), malformed input (422)
- **Signed image manifests**: uploaded images are accepted only if their SHA-256 set hash matches
  the device-signed manifest
- **Owner/viewer permissions** and **authorizations that stay pending until the device acks**
- **Phone alerts with ntfy**: a real push when `NTFY_TOPIC` is set, simulated otherwise. If the push
  fails, the event and alert are still stored
- **Privacy by design**: no raw sensor data is stored, only event summaries; images are kept
  for 30 days, owner-only
- **Resilience**: offline-queue flushes, lost acks and backend outages produce **0 missing and
  0 duplicate events**; late tamper events are grouped into one summary alert

## Results (integration harness)

| Scenario | Result |
| --- | --- |
| Lost ack, device retries 3 times | 1 event stored, 0 duplicates |
| Event delivered 20 min late from the device queue | Stored as delayed, "Delayed" alert |
| Device restart (sequence jumps +32) | Accepted, no false gap alert |
| Sensor fault message | Stored, health alert sent |
| Malformed input (empty, short, long, bad version) | All rejected with 422 |
| Backend outage, 20 queued events, connection drops mid-flush | 25/25 events, 0 missing, 0 duplicates, 1 summary alert |
| Alert latency (receive → alert stored, 200 events) | ~0.9 ms median, ~1.5 ms p95 |

The harness simulates ntfy, so these numbers leave out phone delivery.

Full output: [`docs/harness_output.txt`](docs/harness_output.txt) and [`docs/demo_output.txt`](docs/demo_output.txt).

## How a message is processed

```mermaid
flowchart LR
    D[ESP32 device] -->|69-byte signed message| S[1. Schema check]
    S --> R[2. Device registered?]
    R --> M[3. HMAC tag valid?]
    M --> Q[4. Sequence / replay / duplicate]
    Q --> T[5. Store event]
    T --> A[6. Alert decision]
    A --> K[7. Ack device]
    A -->|physical / cyber / health| N[Owner notification]
```

Each step stops at the first failure and logs a security anomaly. A retry is byte-identical to
the original, so processing is idempotent: duplicates are acknowledged but create no new record
or alert.

## Tech stack

Python · FastAPI · SQLite · ntfy · pytest · Docker · GitHub Actions

## Project layout

| File | Purpose |
| --- | --- |
| `core.py` | Validation, deduplication, storage, alerts, authorizations, permissions, image retention |
| `app.py` | FastAPI endpoints wrapping `core.py` |
| `codes.py` | Shared event/action code tables and alert rules |
| `device_sim.py` | Test sender that builds and signs messages in the device's 69-byte layout |
| `demo.py` | Runs every message case and prints the results |
| `harness.py` | Integration harness: packet loss, delay, restart, sensor fault, malformed input, outage |
| `send_event.py` | Sends one signed message to the running server, using a result from the event classifier |
| `show_db.py` | Prints the stored events, alerts and duplicate-check rows |
| `tests/` | pytest suite (runs on every push via GitHub Actions) |

## Run it

```bash
# tests
pip install -r requirements-dev.txt
pytest -v

# demo and harness (no installs needed)
python3 demo.py
python3 harness.py

# API server
pip install -r requirements.txt
uvicorn app:app --reload        # open http://127.0.0.1:8000/docs

# or with Docker
docker build -t securesense .
docker run -p 8000:8000 -v securesense-data:/data securesense
```

## Demo: signed message to phone alert

1. On your phone, install the free ntfy app and subscribe to a topic name you make up, such as
   `your-private-topic`. Pick something hard to guess and keep it out of this repo: anyone who
   knows the name can read your alerts or send fake ones.
2. Start the server in one terminal:

   ```bash
   pip install -r requirements.txt
   export NTFY_TOPIC=your-private-topic   # leave this out to simulate the alert
   uvicorn app:app
   ```

3. Send a message from a second terminal:

   ```bash
   python3 send_event.py        # stored, alert sent to the phone
   python3 send_event.py        # same bytes again: duplicate, no second alert
   python3 show_db.py           # what the backend stored
   ```

To start over, stop the server and delete `securesense.db` and `sent_seq_*.bin`.

In our one recorded run (Nov 19, 2026), the ntfy request took 296 ms and the whole reply 361 ms.
The sender was `send_event.py` on a laptop, not the ESP32.

## Status

The backend runs end to end against simulated device messages, and a real ntfy alert has reached
a phone. No real ESP32 has sent it a message yet. Next: connecting to the ESP32 firmware, email
fallback for alerts, and the owner web app.

Notes: the key in `device_sim.py` is a fixed **test key**; real keys come from device
enrollment. Login is not built yet, so the `X-User-Id` header stands in for the signed-in user.

## Team

Four-person capstone team: hardware/firmware, event classification, device security
(message format, keys, audit log), and backend/alerting (me, this repo).
