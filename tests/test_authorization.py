"""Authorizations stay pending until the device acks, and only owners can create them."""

from conftest import T0

import core


def test_authorization_is_pending_until_device_acks(db):
    status, a = core.create_authorization(db, 1, 1, "open", 5, now=T0)
    assert status == 201 and a["status"] == "pending"
    assert core.refresh_status(db, a["auth_id"], T0 + 1)["status"] == "pending"

    status, r = core.device_ack_authorization(db, 1, a["auth_id"], now=T0 + 2)
    assert status == 200 and r["status"] == "active"
    assert core.refresh_status(db, a["auth_id"], T0 + 2 + 300)["status"] == "expired"


def test_no_ack_in_10_seconds_fails(db):
    _, a = core.create_authorization(db, 1, 1, "open", 5, now=T0)
    assert core.refresh_status(db, a["auth_id"], T0 + 11)["status"] == "failed"


def test_late_ack_is_rejected(db):
    _, a = core.create_authorization(db, 1, 1, "open", 5, now=T0)
    status, r = core.device_ack_authorization(db, 1, a["auth_id"], now=T0 + 20)
    assert status == 409 and r["status"] == "failed"


def test_viewer_cannot_authorize(db):
    status, _ = core.create_authorization(db, 2, 1, "open", 5, now=T0)
    assert status == 403


def test_invalid_action_or_duration_is_rejected(db):
    assert core.create_authorization(db, 1, 1, "fly", 5, now=T0)[0] == 422
    assert core.create_authorization(db, 1, 1, "open", 61, now=T0)[0] == 422


def test_owner_can_cancel(db):
    _, a = core.create_authorization(db, 1, 1, "both", 10, now=T0)
    status, r = core.cancel_authorization(db, 1, a["auth_id"], now=T0 + 1)
    assert status == 200 and r["status"] == "cancelled"


def test_permissions_table():
    assert core.PERMISSIONS["view_events"] == {"owner", "viewer"}
    assert core.PERMISSIONS["view_images"] == {"owner"}
    assert core.PERMISSIONS["revoke_device"] == {"owner"}
