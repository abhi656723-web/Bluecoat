
import sqlite3
import time
from pathlib import Path
from contextlib import closing

from aegis_usb_v2.protocol import exam_id


class BluetoothPolicy:

    MODES = ("BLOCKED", "VERIFY", "UNRESTRICTED")

    def __init__(self, path=None):

        self.path = Path(
            path or Path.home()
            / "aegis-pki"
            / "usb_v2_server.db"
        )

        if not self.path.exists():
            raise RuntimeError("Existing exam database not found")

        with closing(self.connect()) as db:
            with db:
                db.execute("""
                    CREATE TABLE IF NOT EXISTS bluetooth_permissions (
                        device_id TEXT PRIMARY KEY,
                        exam_id TEXT NOT NULL,
                        revision INTEGER NOT NULL,
                        mode TEXT NOT NULL,
                        expires_at REAL,
                        updated_at REAL NOT NULL
                    )
                """)

    def connect(self):
        db = sqlite3.connect(self.path, timeout=8)
        db.row_factory = sqlite3.Row
        return db

    def command(self, device_id):

        with closing(self.connect()) as db:
            db.execute("BEGIN")

            exam = db.execute("""
                SELECT exam_id, revision, state
                FROM commands
                WHERE device_id=?
            """, (device_id,)).fetchone()

            if not exam:
                return {"state": "IDLE"}

            if exam["state"] == "ENDED":
                return {
                    "state": "ENDED",
                    "exam_id": exam["exam_id"],
                    "exam_revision": exam["revision"]
                }

            permission = db.execute("""
                SELECT * FROM bluetooth_permissions
                WHERE device_id=? AND exam_id=?
            """, (
                device_id,
                exam["exam_id"]
            )).fetchone()

            mode = "BLOCKED"
            revision = 0
            expires_at = None

            if permission:
                revision = permission["revision"]
                expires_at = permission["expires_at"]

                if expires_at is None or expires_at > time.time():
                    mode = permission["mode"]

            return {
                "state": "ACTIVE",
                "exam_id": exam["exam_id"],
                "exam_revision": exam["revision"],
                "bluetooth_revision": revision,
                "mode": mode,
                "expires_at": expires_at
            }

    def set_permission(
        self,
        session,
        devices,
        mode,
        duration=60
    ):

        session = exam_id(session)

        if mode not in self.MODES:
            raise ValueError("Invalid Bluetooth mode")

        if mode == "VERIFY":
            if type(duration) is not int or not 10 <= duration <= 120:
                raise ValueError("Verification must be 10-120 seconds")

        if not isinstance(devices, list) or not devices:
            raise ValueError("Select at least one computer")

        if any(not isinstance(d, str) or not d for d in devices):
            raise ValueError("Invalid computer ID")

        devices = list(dict.fromkeys(devices))

        with closing(self.connect()) as db:
            with db:

                db.execute("BEGIN IMMEDIATE")

                for device in devices:

                    exam = db.execute("""
                        SELECT * FROM commands
                        WHERE device_id=?
                        AND exam_id=?
                        AND state='ACTIVE'
                    """, (device, session)).fetchone()

                    if not exam:
                        raise ValueError(
                            f"{device}: not in active exam"
                        )

                    old = db.execute("""
                        SELECT revision
                        FROM bluetooth_permissions
                        WHERE device_id=?
                    """, (device,)).fetchone()

                    revision = old["revision"] + 1 if old else 1

                    now = time.time()

                    expires = (
                        now + duration
                        if mode == "VERIFY"
                        else None
                    )

                    db.execute("""
                        INSERT INTO bluetooth_permissions
                        VALUES (?, ?, ?, ?, ?, ?)

                        ON CONFLICT(device_id) DO UPDATE SET
                            exam_id=excluded.exam_id,
                            revision=excluded.revision,
                            mode=excluded.mode,
                            expires_at=excluded.expires_at,
                            updated_at=excluded.updated_at
                    """, (
                        device,
                        session,
                        revision,
                        mode,
                        expires,
                        now
                    ))

        return {
            "updated": len(devices),
            "mode": mode
        }
