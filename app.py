"""FastAPI wrapper around core.py.

Run:   pip install fastapi uvicorn
       uvicorn app:app --reload
Docs:  http://127.0.0.1:8000/docs

Login is not built yet: the X-User-Id header stands in for the signed-in user
(1 = owner, 2 = viewer in the test setup).
"""

import os
import time

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

import core
from device_sim import test_key

db = core.connect(os.environ.get("SECURESENSE_DB", "securesense.db"))
if db.execute("SELECT 1 FROM devices WHERE device_id = 1").fetchone() is None:
    core.enroll_device(db, 1, "Room 204 Safe", key_id=1, key=test_key(1), last_seen=41, last_log_index=16)
    core.add_user(db, 1, "Owner", 1, "owner")
    core.add_user(db, 2, "Viewer", 1, "viewer")

app = FastAPI(title="SecureSense backend (MCR III demo)")


def reply(result):
    status, body = result
    return JSONResponse(body, status_code=status)


# ----- device-facing -----

@app.post("/api/v1/device/events")
async def device_events(request: Request):
    """Body = the raw 69-byte message (application/octet-stream)."""
    return reply(core.handle_message(db, await request.body()))


@app.post("/api/v1/device/{device_id}/authorizations/{auth_id}/ack")
async def device_auth_ack(device_id: int, auth_id: int):
    # TODO with Student C: this ack must be signed like other device messages.
    return reply(core.device_ack_authorization(db, device_id, auth_id))


# ----- app-facing -----

class AuthRequest(BaseModel):
    action: str      # open / move / both
    minutes: int     # 1-60


@app.post("/api/v1/devices/{device_id}/authorizations")
async def start_authorization(device_id: int, req: AuthRequest, x_user_id: int = Header()):
    return reply(core.create_authorization(db, x_user_id, device_id, req.action, req.minutes))


@app.get("/api/v1/authorizations/{auth_id}")
async def authorization_status(auth_id: int, x_user_id: int = Header()):
    a = core.refresh_status(db, auth_id, now=time.time())
    if a is None or not core.allowed(db, x_user_id, a["device_id"], "view_events"):
        return JSONResponse({"error": "not found"}, status_code=404)
    return dict(a)


@app.delete("/api/v1/authorizations/{auth_id}")
async def cancel(auth_id: int, x_user_id: int = Header()):
    return reply(core.cancel_authorization(db, x_user_id, auth_id))


@app.get("/api/v1/devices/{device_id}/events")
async def list_events(device_id: int, x_user_id: int = Header()):
    if not core.allowed(db, x_user_id, device_id, "view_events"):
        return JSONResponse({"error": "not allowed"}, status_code=403)
    rows = db.execute("SELECT * FROM events WHERE device_id = ? ORDER BY seq DESC", (device_id,))
    return [dict(r) for r in rows]


@app.get("/api/v1/devices/{device_id}/alerts")
async def list_alerts(device_id: int, x_user_id: int = Header()):
    if not core.allowed(db, x_user_id, device_id, "view_events"):
        return JSONResponse({"error": "not allowed"}, status_code=403)
    rows = db.execute("SELECT * FROM alerts WHERE device_id = ? ORDER BY alert_id DESC", (device_id,))
    return [dict(r) for r in rows]
