import json
import ssl
import time
import sqlite3
import urllib.request

from pathlib import Path

DATA = Path.home() / "aegis-pki"
PKI = DATA / "windows-student"

EVENT_FILE = DATA / "usb-events.jsonl"
SENT_DB = DATA / "usb_sent.db"

SERVER = "https://192.168.112.1:8000/events/usb"

context = ssl.create_default_context(
    cafile=str(PKI / "ca.crt")
)

context.minimum_version = ssl.TLSVersion.TLSv1_2

context.load_cert_chain(
    str(PKI / "device.crt"),
    str(PKI / "device.key")
)

db = sqlite3.connect(SENT_DB)

db.execute("""
    CREATE TABLE IF NOT EXISTS sent_events (
        event_id TEXT PRIMARY KEY
    )
""")

db.commit()


def already_sent(event_id):

    result = db.execute("""
        SELECT event_id FROM sent_events
        WHERE event_id = ?
    """, (event_id,)).fetchone()

    return result is not None


def mark_sent(event_id):

    db.execute("""
        INSERT OR IGNORE INTO sent_events
        VALUES (?)
    """, (event_id,))

    db.commit()


def send_event(event):

    request = urllib.request.Request(
        SERVER,
        data=json.dumps(event).encode(),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with urllib.request.urlopen(
        request, context=context, timeout=5
    ) as response:

        result = json.loads(response.read())

        if (
            result.get("status") in ["recorded", "duplicate"]
            and result.get("device_id") == "LAB-PC-WIN-001"
        ):
            mark_sent(event["event_id"])
            print(
                "DELIVERED:",
                event["event"],
                event["peripheral"],
                flush=True
            )
        else:
            raise ValueError("Unexpected server response")


print("AEGIS USB Event Sender Started")

try:
    while True:

        if EVENT_FILE.exists():

            lines = EVENT_FILE.read_text(
                encoding="utf-8"
            ).splitlines()

            for line in lines:

                try:
                    event = json.loads(line)

                    if not isinstance(event, dict):
                        continue

                    if "event_id" not in event:
                        continue

                except ValueError:
                    continue

                if already_sent(event["event_id"]):
                    continue

                try:
                    send_event(event)

                except Exception as error:
                    print(
                        "Delivery unavailable. Will retry:",
                        error,
                        flush=True
                    )
                    break

        time.sleep(3)

except KeyboardInterrupt:
    print("\nEvent sender stopped")

finally:
    db.close()
