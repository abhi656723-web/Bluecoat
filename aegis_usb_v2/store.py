"""Teacher session state, reports, and deduplicated USB events."""
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from .protocol import text, exam_id, revision, validate_policy

def now():
    return datetime.now(timezone.utc).isoformat()

class Store:
    def __init__(self, path=None):
        self.path = Path(path or Path.home() / "aegis-pki" / "usb_v2_server.db")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS commands (
                    device_id TEXT PRIMARY KEY, exam_id TEXT NOT NULL,
                    revision INTEGER NOT NULL, state TEXT NOT NULL,
                    policy TEXT NOT NULL, phase TEXT NOT NULL DEFAULT 'WAITING',
                    detail TEXT NOT NULL DEFAULT '', reported_at TEXT
                );
                CREATE TABLE IF NOT EXISTS events (
                    device_id TEXT NOT NULL, event_id TEXT NOT NULL,
                    exam_id TEXT NOT NULL, event_type TEXT NOT NULL,
                    peripheral TEXT NOT NULL, occurred_at TEXT NOT NULL,
                    received_at TEXT NOT NULL, decision TEXT NOT NULL,
                    enforcement TEXT NOT NULL,
                    PRIMARY KEY(device_id,event_id)
                );
            """)

    @contextmanager
    def db(self):
        db = sqlite3.connect(self.path, timeout=8)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def start(self, devices, policy):
        policy = validate_policy(policy)
        devices = list(dict.fromkeys(text(i, "device ID") for i in devices))
        if not devices:
            raise ValueError("Select at least one device")
        session = str(uuid.uuid4())
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            for device in devices:
                row = db.execute("SELECT * FROM commands WHERE device_id=?", (device,)).fetchone()
                if row and (row["state"] != "ENDED" or row["phase"] != "RELEASED"):
                    raise ValueError(f"{device}: previous exam must be ended and release acknowledged")
                rev = row["revision"] + 1 if row else 1
                db.execute("""INSERT INTO commands(device_id,exam_id,revision,state,policy,phase,detail,reported_at)
                    VALUES(?,?,?,'ACTIVE',?,'WAITING','',NULL)
                    ON CONFLICT(device_id) DO UPDATE SET exam_id=excluded.exam_id,
                    revision=excluded.revision,state='ACTIVE',policy=excluded.policy,
                    phase='WAITING',detail='',reported_at=NULL""",
                    (device, session, rev, json.dumps(policy)))
        return session

    def end(self, session):
        session = exam_id(session)
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute("UPDATE commands SET state='ENDED',revision=revision+1,phase='WAITING_RELEASE',detail='',reported_at=NULL WHERE exam_id=? AND state='ACTIVE'", (session,))
            if not rows.rowcount:
                raise ValueError("No active devices in that exam")

    def command(self, device):
        with self.db() as db:
            row = db.execute("SELECT * FROM commands WHERE device_id=?", (device,)).fetchone()
        if not row:
            return {"state": "IDLE"}
        result = {k: row[k] for k in ("exam_id","revision","state")}
        if result["state"] == "ACTIVE":
            result["policy"] = json.loads(row["policy"])
        return result

    def report(self, device, data):
        session = exam_id(data.get("exam_id"))
        rev = revision(data.get("revision"))
        phase = data.get("phase")
        detail = text(data.get("detail"), "detail", 500)
        if phase not in ("CONFIGURED_UNVERIFIED", "ERROR", "RELEASED"):
            raise ValueError("Invalid phase")
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM commands WHERE device_id=?", (device,)).fetchone()
            if not row or row["exam_id"] != session or row["revision"] != rev:
                return False
            if phase == "RELEASED" and row["state"] != "ENDED":
                raise ValueError("Release not requested")
            if phase == "CONFIGURED_UNVERIFIED" and row["state"] != "ACTIVE":
                return False
            db.execute("UPDATE commands SET phase=?,detail=?,reported_at=? WHERE device_id=?",
                       (phase,detail,now(),device))
        return True

    def event(self, device, data):
        session = exam_id(data.get("exam_id"))
        event_id = exam_id(data.get("event_id"))
        event_type = data.get("event_type")
        if event_type not in ("USB_CONNECTED", "USB_REMOVED", "POLICY_DRIFT"):
            raise ValueError("Invalid event")
        peripheral = text(data.get("peripheral"), "peripheral")
        occurred = text(data.get("occurred_at"), "time", 80)
        datetime.fromisoformat(occurred)
        decision = data.get("decision")
        if decision not in ("RESTRICTION_REQUIRED", "REMOVED", "SYSTEM_DEVICE_REVIEW", "POLICY_DRIFT"):
            raise ValueError("Invalid decision")
        enforcement = data.get("enforcement")
        if enforcement not in ("CONFIGURED_UNVERIFIED", "NOT_VERIFIED"):
            raise ValueError("Invalid status")
        with self.db() as db:
            row = db.execute("INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?,?)",
                             (device,event_id,session,event_type,peripheral,occurred,now(),decision,enforcement))
            return row.rowcount > 0

    def status(self):
        with self.db() as db:
            return [dict(row) for row in db.execute("SELECT device_id, exam_id, revision, state, phase, detail, reported_at FROM commands ORDER BY device_id")]

    def events(self, limit=100):
        with self.db() as db:
            return [dict(row) for row in db.execute("SELECT * FROM events ORDER BY received_at DESC LIMIT ?", (limit,))]
