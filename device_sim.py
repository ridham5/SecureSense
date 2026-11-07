"""Test sender: builds and signs 69-byte messages using Student C's MCR II layout.

This stands in for the device until Student C's packing code is ready.
Layout (big-endian, no padding):
  version 1B | msg_type 1B | device_id 8B | key_id 1B | seq 4B | timestamp 4B |
  event_class 1B | action 1B | confidence 1B | health 1B | flags 2B |
  feature_summary 8B | log_index 4B            -> 37-byte body
  tag = HMAC-SHA256(key, b"SS-MSG-v1" + body)  -> 32 bytes, total 69
"""

import hashlib
import hmac
import struct

BODY_FORMAT = ">BBQBIIBBBBH8sI"
CONTEXT = b"SS-MSG-v1"


def test_key(device_id):
    """Fixed TEST key for the demo only. Real keys come from enrollment (Student C)."""
    return hashlib.sha256(f"securesense test key for device {device_id}".encode()).digest()


test_key.__test__ = False  # tell pytest this is a helper, not a test


def feature_summary(door=False, impact=False, light=False, impact_peak_mg=0, light_delta_lux=0.0, duration=0):
    mask = (1 if door else 0) | (2 if impact else 0) | (4 if light else 0)
    return struct.pack(">HHhH", mask, impact_peak_mg, round(light_delta_lux * 10), duration)


def build_message(key, *, device_id=1, key_id=1, seq, timestamp, msg_type=0x01,
                  event_class=0x00, action=0x00, confidence=0, health=0, flags=0,
                  features=b"\x00" * 8, log_index=0, version=1):
    body = struct.pack(BODY_FORMAT, version, msg_type, device_id, key_id, seq, timestamp,
                       event_class, action, confidence, health, flags, features, log_index)
    tag = hmac.new(key, CONTEXT + body, hashlib.sha256).digest()
    return body + tag


MANIFEST_FORMAT = ">BBQBIIIB32s"


def build_manifest(key, images, *, device_id=1, key_id=1, seq, timestamp, ref_seq, version=1):
    """88-byte image manifest (msg_type 0x05): hash over the image hashes in capture order."""
    set_hash = hashlib.sha256(b"".join(hashlib.sha256(img).digest() for img in images)).digest()
    body = struct.pack(MANIFEST_FORMAT, version, 0x05, device_id, key_id, seq, timestamp, ref_seq,
                       len(images), set_hash)
    return body + hmac.new(key, CONTEXT + body, hashlib.sha256).digest()


def worked_example(key):
    """Student C's MCR II worked example: device 1, seq 42, unauthorized opening."""
    return build_message(
        key, device_id=1, key_id=1, seq=42, timestamp=1793715725,
        event_class=0x03, action=0x01, confidence=90, health=0, flags=0x0011,
        features=feature_summary(door=True, light=True, light_delta_lux=62.5),
        log_index=17,
    )


if __name__ == "__main__":
    msg = worked_example(test_key(1))
    print("body (37 B):", msg[:37].hex(" "))
    print("tag  (32 B):", msg[37:].hex(" "))
    print("total:", len(msg), "bytes")
