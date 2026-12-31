"""Shared code tables: numbers in the 69-byte message <-> names in the app.

Event names match Student B's state machine. The numbers are a proposal to
agree with Students B and C (Student C's MCR II example uses 0x03 for
unauthorized opening, so that number is kept).
"""

MSG_TYPES = {
    0x01: "EVENT",
    0x02: "HEARTBEAT",
    0x03: "LOG_ANCHOR",
    0x04: "SENSOR_FAULT",
    0x05: "IMAGE_MANIFEST",   # 88-byte message (Student C)
}

EVENT_TYPES = {
    0x00: "NONE",                  # used by heartbeats
    0x01: "AUTHORIZED_OPENING",
    0x02: "BENIGN_DISTURBANCE",
    0x03: "UNAUTHORIZED_OPENING",
    0x04: "FORCED_MOVEMENT",
    0x05: "RELOCATION_TILT",
    0x06: "REPEATED_PROBING",
    0x07: "SENSOR_FAULT",
    0x08: "UNCERTAIN",
}

ACTIONS = {                # matches Student B's classify_result_t action field
    0x00: "LOG",
    0x01: "ALERT",
    0x02: "SOFT_NOTICE",
    0x03: "HEALTH_ALERT",
}

# Flag bits (Student C's layout)
FLAG_TIME_SYNCED = 1 << 0
FLAG_AUTH = 1 << 1
FLAG_FROM_QUEUE = 1 << 2
FLAG_QUEUE_OVERFLOW = 1 << 3
FLAG_HAS_IMAGE = 1 << 4
FLAG_SENSOR_WARNING = 1 << 5

# Alert rules (MCR II, updated with Student B's names)
TAMPER_EVENTS = {"UNAUTHORIZED_OPENING", "FORCED_MOVEMENT", "RELOCATION_TILT", "REPEATED_PROBING"}
LOG_ONLY_EVENTS = {"AUTHORIZED_OPENING", "BENIGN_DISTURBANCE", "UNCERTAIN", "NONE"}
HEALTH_EVENTS = {"SENSOR_FAULT"}

READABLE = {
    "AUTHORIZED_OPENING": "Authorized opening",
    "BENIGN_DISTURBANCE": "Benign disturbance",
    "UNAUTHORIZED_OPENING": "Unauthorized opening",
    "FORCED_MOVEMENT": "Forced movement",
    "RELOCATION_TILT": "Relocation / tilt",
    "REPEATED_PROBING": "Repeated probing",
    "SENSOR_FAULT": "Sensor fault",
    "UNCERTAIN": "Uncertain",
    "NONE": "None",
}
