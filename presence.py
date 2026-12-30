import sqlite3
import time
from pathlib import Path
from contextlib import closing
from device_registry import find_authorized_device

DB = Path.home() / "aegis-pki" / "devices.db"

OFFLINE_TIMEOUT = 20


def connect():
    db = sqlite3.connect(DB, timeout=5)

    db.execute("""
        CREATE TABLE IF NOT EXISTS device_presence (
            device_id TEXT PRIMARY KEY,
            last_seen REAL NOT NULL
        )
    """)

    db.commit()
    return db


def authenticate_and_record(fingerprint):
    device_id = find_authorized_device(fingerprint)

    if device_id is None:
        return None

    with closing(connect()) as db:
        with db:
            db.execute("""
                INSERT INTO device_presence (
                    device_id, last_seen
                )
                VALUES (?, ?)
                ON CONFLICT(device_id)
                DO UPDATE SET last_seen = excluded.last_seen
            """, (device_id, time.time()))

    return device_id


def monitor():
    while True:
        with closing(connect()) as db:
            devices = db.execute("""
                SELECT d.device_id, d.status, p.last_seen
                FROM devices d
                LEFT JOIN device_presence p
                ON d.device_id = p.device_id
                ORDER BY d.device_id
            """).fetchall()

        print("\n--- AEGIS DEVICE MONITOR ---")

        for device_id, status, last_seen in devices:
            age = (
                int(time.time() - last_seen)
                if last_seen is not None
                else None
            )

            if status != "authorized":
                state = "REVOKED"

            elif age is None:
                state = "NEVER CONNECTED"

            elif age > OFFLINE_TIMEOUT:
                state = "OFFLINE"

            else:
                state = "ONLINE"

            last = f"{age}s ago" if age is not None else "Never"

            print(
                f"{device_id} | {state} | Last heartbeat: {last}"
            )

        time.sleep(2)


if __name__ == "__main__":
    try:
        monitor()
    except KeyboardInterrupt:
        print("\nMonitor stopped")
