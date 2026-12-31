"""Send ONE signed 69-byte message to the running FastAPI backend (MCR IV demo).

Input is Student B's classify.c output for the unauthorized opening at 108.2 s
in Student A's final CSV:
    classify_result_t r1 = {0x03, 0x01, 100, 0x000D, 9, 749, 10};

Run (with the server already running in another Terminal tab):
    python3 send_event.py            # sends seq 42
    python3 send_event.py            # run again: same message -> duplicate
    python3 send_event.py 43         # a new message with seq 43
"""

import json
import struct
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from device_sim import build_message, test_key

URL = "http://127.0.0.1:8000/api/v1/device/events"

# Student B's classify_result_t (r1)
r1 = {"event_class": 0x03, "action": 0x01, "confidence": 100, "evidence_bits": 0x000D,
      "impact_peak_mg": 9, "light_change_x10": 749, "duration_x10": 10}

seq = int(sys.argv[1]) if len(sys.argv) > 1 else 42
features = struct.pack(">HHhH", r1["evidence_bits"], r1["impact_peak_mg"],
                       r1["light_change_x10"], r1["duration_x10"])
# A real device resends the exact same bytes if it never got the ack, so a message
# for a given seq is built once, saved, and reused on every later run.
saved = Path(f"sent_seq_{seq}.bin")
if saved.exists():
    msg = saved.read_bytes()
    print(f"Re-sending the saved message for seq {seq} (same bytes, like a device retry)\n")
else:
    msg = build_message(test_key(1), device_id=1, key_id=1, seq=seq, timestamp=int(time.time()),
                        event_class=r1["event_class"], action=r1["action"], confidence=r1["confidence"],
                        health=0, flags=0x0001, features=features, log_index=seq - 25)
    saved.write_bytes(msg)

print("classify_result_t r1 -> 69-byte message fields")
print(f"  event_class 0x{r1['event_class']:02X}, action 0x{r1['action']:02X}, confidence {r1['confidence']}")
print(f"  feature_summary = {features.hex(' ')}  (evidence bits, impact mg, light x10, duration x10)")
print(f"  device_id 1, seq {seq}, timestamp now, flags 0x0001 (time synced)")
print(f"body ({len(msg[:37])} B): {msg[:37].hex(' ')}")
print(f"tag  ({len(msg[37:])} B): {msg[37:].hex(' ')}")
print(f"total: {len(msg)} bytes\n")

req = urllib.request.Request(URL, data=msg, method="POST",
                             headers={"Content-Type": "application/octet-stream"})
start = time.perf_counter()
try:
    with urllib.request.urlopen(req, timeout=15) as resp:
        status, body = resp.status, resp.read()
except urllib.error.HTTPError as e:
    status, body = e.code, e.read()
except urllib.error.URLError:
    sys.exit("Could not reach the backend. Is the server running? (python3 -m uvicorn app:app)")
ms = (time.perf_counter() - start) * 1000

print(f"Backend replied HTTP {status} in {ms:.0f} ms (includes the ntfy alert):")
print(json.dumps(json.loads(body), indent=2))
