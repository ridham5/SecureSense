"""Print what the backend stored in its database (securesense.db, or SECURESENSE_DB if set).

Run:  python3 show_db.py
"""

import os
import sqlite3
import time

db = sqlite3.connect(os.environ.get("SECURESENSE_DB", "securesense.db"))
db.row_factory = sqlite3.Row


def when(t):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)) if t else "-"


print("events table")
for r in db.execute("SELECT event_id, device_id, seq, event_type, action, confidence, evidence_mask, "
                    "impact_peak_mg, light_delta_lux, device_time, received_at FROM events ORDER BY seq"):
    print(f"  #{r['event_id']}  device {r['device_id']}  seq {r['seq']}  {r['event_type']}  {r['action']}  "
          f"conf {r['confidence']:.2f}  evidence 0x{r['evidence_mask']:04X}  impact {r['impact_peak_mg']} mg  "
          f"light +{r['light_delta_lux']} lux  happened {when(r['device_time'])}  received {when(r['received_at'])}")

print("\nalerts table")
for r in db.execute("SELECT alert_id, category, event_id, text, channel, sent_at FROM alerts ORDER BY alert_id"):
    print(f"  #{r['alert_id']}  {r['category']}  event {r['event_id']}  via {r['channel']}  at {when(r['sent_at'])}")
    print(f"      \"{r['text']}\"")

print("\nreceived_messages (duplicate check window)")
for r in db.execute("SELECT seq, msg_hash, received_at FROM received_messages WHERE msg_type='EVENT' ORDER BY seq"):
    print(f"  seq {r['seq']}  sha256 {r['msg_hash'][:16]}...  at {when(r['received_at'])}")
