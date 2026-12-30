import sqlite3
import hashlib
import ssl
import argparse
from pathlib import Path

DB = Path.home() / "aegis-pki" / "devices.db"


def connect():
    db = sqlite3.connect(DB)

    db.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            device_id TEXT PRIMARY KEY,
            fingerprint TEXT UNIQUE NOT NULL,
            status TEXT NOT NULL DEFAULT 'authorized',
            registered_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    db.commit()
    return db


def register(device_id, certificate_path):
    certificate = Path(certificate_path).read_text()
    der = ssl.PEM_cert_to_DER_cert(certificate)
    fingerprint = hashlib.sha256(der).hexdigest()

    with connect() as db:
        db.execute(
            """
            INSERT INTO devices
            (device_id, fingerprint, status)
            VALUES (?, ?, 'authorized')
            """,
            (device_id, fingerprint)
        )

    print("Registered:", device_id)


def find_authorized_device(fingerprint):
    with connect() as db:
        result = db.execute(
            """
            SELECT device_id FROM devices
            WHERE fingerprint = ?
            AND status = 'authorized'
            """,
            (fingerprint,)
        ).fetchone()

    return result[0] if result else None


def set_status(device_id, status):
    with connect() as db:
        result = db.execute(
            "UPDATE devices SET status = ? WHERE device_id = ?",
            (status, device_id)
        )

    if result.rowcount:
        print(device_id, status)
    else:
        print("Device not found")


def list_devices():
    with connect() as db:
        devices = db.execute(
            "SELECT device_id, status, registered_at FROM devices"
        ).fetchall()

    for device in devices:
        print(*device, sep=" | ")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "action",
        choices=["register", "list", "revoke", "activate"]
    )

    parser.add_argument("device_id", nargs="?")
    parser.add_argument("certificate", nargs="?")

    args = parser.parse_args()

    if args.action == "register":
        if not args.device_id or not args.certificate:
            parser.error("Device ID and certificate required")
        register(args.device_id, args.certificate)

    elif args.action == "list":
        list_devices()

    elif args.action == "revoke":
        set_status(args.device_id, "revoked")

    elif args.action == "activate":
        set_status(args.device_id, "authorized")
