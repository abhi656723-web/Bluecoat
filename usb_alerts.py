import sqlite3
import uuid
from pathlib import Path
from contextlib import closing
from datetime import datetime, timezone

DB = Path.home() / "aegis-pki" / "usb_alerts.db"


def connect():
    db = sqlite3.connect(DB, timeout=5)

    db.execute("""
        CREATE TABLE IF NOT EXISTS usb_events (
            device_id TEXT NOT NULL,
            event_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            peripheral TEXT NOT NULL,
            decision TEXT NOT NULL,
            enforcement TEXT NOT NULL,
            received_at TEXT NOT NULL,
            is_test INTEGER NOT NULL,
            PRIMARY KEY(device_id, event_id)
        )
    """)

    db.commit()
    return db


def record_usb_event(device_id, data):

    event_id = str(uuid.UUID(str(data.get("event_id"))))
    event_type = data.get("event")
    peripheral = data.get("peripheral")
    decision = data.get("decision")
    enforcement = data.get("enforcement")

    allowed = {
        "USB_CONNECTED": [
            "RESTRICTION_REQUIRED",
            "DEVICE_APPROVAL_REQUIRED",
            "PROTECTED_SYSTEM_DEVICE"
        ],
        "USB_REMOVED": ["REMOVED"]
    }

    if not isinstance(peripheral, str):
        raise ValueError("Invalid peripheral")

    if not 1 <= len(peripheral) <= 200:
        raise ValueError("Invalid peripheral length")

    if not peripheral.isprintable():
        raise ValueError("Invalid peripheral name")

    if not isinstance(event_type, str):
        raise ValueError("Invalid event")

    if event_type not in allowed:
        raise ValueError("Invalid event")

    if decision not in allowed[event_type]:
        raise ValueError("Invalid decision")

    if enforcement != "NOT_VERIFIED":
        raise ValueError("Invalid enforcement status")

    received_at = datetime.now(timezone.utc).isoformat()
    is_test = int(data.get("test") is True)

    with closing(connect()) as db:
        with db:
            result = db.execute("""
                INSERT OR IGNORE INTO usb_events
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                device_id, event_id, event_type,
                peripheral, decision, enforcement,
                received_at, is_test
            ))

            inserted = result.rowcount > 0

    if inserted:
        print("\n--- USB SECURITY EVENT ---")
        print("Device:", device_id)
        print("Event:", event_type)
        print("Peripheral:", peripheral)
        print("Decision:", decision)
        print("Enforcement:", enforcement)
        print("Test event:", bool(is_test))

    return inserted


def list_alerts():
    with closing(connect()) as db:

        events = db.execute("""
            SELECT device_id, event_type, peripheral,
                   decision, enforcement, received_at, is_test
            FROM usb_events
            ORDER BY received_at DESC
        """).fetchall()

    for event in events:
        print(*event, sep=" | ")


if __name__ == "__main__":
    list_alerts()
