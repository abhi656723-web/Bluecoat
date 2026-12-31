"""Bluetooth control-plane telemetry; no keystrokes, audio or packet contents."""
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from aegis_usb_v2.protocol import exam_id, revision, text


class BluetoothTelemetry:
    def __init__(self, path):
        self.path = Path(path)
        with closing(self.connect()) as db, db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS bluetooth_reports (
                device_id TEXT PRIMARY KEY, exam_id TEXT NOT NULL,
                exam_revision INTEGER NOT NULL, bluetooth_revision INTEGER NOT NULL,
                phase TEXT NOT NULL, detail TEXT NOT NULL, reported_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS bluetooth_audit (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, occurred_at REAL NOT NULL,
                device_id TEXT NOT NULL, exam_id TEXT NOT NULL,
                action TEXT NOT NULL, detail TEXT NOT NULL
            );
            CREATE TRIGGER IF NOT EXISTS bluetooth_audit_insert
            AFTER INSERT ON bluetooth_permissions
            BEGIN
              INSERT INTO bluetooth_audit(occurred_at,device_id,exam_id,action,detail)
              VALUES(NEW.updated_at,NEW.device_id,NEW.exam_id,'PERMISSION',
                     NEW.mode || ' | revision ' || NEW.revision ||
                     CASE WHEN NEW.expires_at IS NULL THEN '' ELSE ' | expires ' ||
                     datetime(NEW.expires_at,'unixepoch') || ' UTC' END);
            END;
            CREATE TRIGGER IF NOT EXISTS bluetooth_audit_update
            AFTER UPDATE ON bluetooth_permissions
            BEGIN
              INSERT INTO bluetooth_audit(occurred_at,device_id,exam_id,action,detail)
              VALUES(NEW.updated_at,NEW.device_id,NEW.exam_id,'PERMISSION',
                     NEW.mode || ' | revision ' || NEW.revision ||
                     CASE WHEN NEW.expires_at IS NULL THEN '' ELSE ' | expires ' ||
                     datetime(NEW.expires_at,'unixepoch') || ' UTC' END);
            END;
            """)

    def connect(self):
        db = sqlite3.connect(self.path, timeout=8)
        db.row_factory = sqlite3.Row
        return db

    def report(self, device, data):
        session = exam_id(data.get("exam_id"))
        rev = revision(data.get("exam_revision"))
        bt_rev = data.get("bluetooth_revision")
        phase = data.get("phase")
        detail = text(data.get("detail"), "Bluetooth detail", 500)
        if type(bt_rev) is not int or bt_rev < 0:
            raise ValueError("Invalid Bluetooth revision")
        if phase not in ("BLOCKED","ENABLED","ERROR","NO_ADAPTER","RELEASED"):
            raise ValueError("Invalid Bluetooth report")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            exam = db.execute("SELECT * FROM commands WHERE device_id=?", (device,)).fetchone()
            if not exam or exam["exam_id"] != session or exam["revision"] != rev:
                return False
            permission = db.execute(
                "SELECT revision FROM bluetooth_permissions WHERE device_id=? AND exam_id=?",
                (device,session)).fetchone()
            expected = permission["revision"] if permission and exam["state"] == "ACTIVE" else 0
            if bt_rev != expected:
                return False
            if (phase == "RELEASED" and exam["state"] != "ENDED") or (
                exam["state"] == "ENDED" and phase not in ("RELEASED","ERROR")):
                return False
            old = db.execute("SELECT * FROM bluetooth_reports WHERE device_id=?", (device,)).fetchone()
            now = time.time()
            db.execute("""INSERT INTO bluetooth_reports VALUES(?,?,?,?,?,?,?)
                ON CONFLICT(device_id) DO UPDATE SET exam_id=excluded.exam_id,
                exam_revision=excluded.exam_revision, bluetooth_revision=excluded.bluetooth_revision,
                phase=excluded.phase, detail=excluded.detail, reported_at=excluded.reported_at""",
                (device,session,rev,bt_rev,phase,detail,now))
            if not old or any(old[k] != v for k,v in (
                ("exam_id",session),("exam_revision",rev),("bluetooth_revision",bt_rev),
                ("phase",phase),("detail",detail))):
                db.execute("""INSERT INTO bluetooth_audit(occurred_at,device_id,exam_id,action,detail)
                    VALUES(?,?,?,?,?)""",(now,device,session,"AGENT "+phase,detail))
        return True

    def snapshot(self):
        now = time.time()
        with closing(self.connect()) as db:
            db.execute("BEGIN")
            rows = db.execute("""SELECT c.device_id,c.exam_id,c.revision AS exam_revision,
                c.state,p.revision AS bt_rev,p.mode,p.expires_at,
                r.phase AS report_phase,r.detail AS report_detail,r.reported_at,
                r.exam_revision AS report_exam_revision,r.bluetooth_revision AS report_bt_rev
                FROM commands c
                LEFT JOIN bluetooth_permissions p ON p.device_id=c.device_id AND p.exam_id=c.exam_id
                LEFT JOIN bluetooth_reports r ON r.device_id=c.device_id AND r.exam_id=c.exam_id
                ORDER BY c.device_id""").fetchall()
            logs = [dict(r) for r in db.execute("SELECT * FROM bluetooth_audit ORDER BY seq DESC LIMIT 150")]
        result = {}
        for row in rows:
            r = dict(row)
            active = r["state"] == "ACTIVE"
            rev = (r["bt_rev"] or 0) if active else 0
            mode = (r["mode"] or "BLOCKED") if active else "ENDED"
            if mode == "VERIFY" and (r["expires_at"] is None or r["expires_at"] <= now):
                mode = "BLOCKED"
            expected = {"BLOCKED":"BLOCKED","VERIFY":"ENABLED","UNRESTRICTED":"ENABLED","ENDED":"RELEASED"}[mode]
            age = None if r["reported_at"] is None else max(0,now-r["reported_at"])
            current = r["report_exam_revision"] == r["exam_revision"] and r["report_bt_rev"] == rev
            phase = r["report_phase"]
            if not current: health = "PENDING"
            elif (age is None or age > 40) and not (mode == "ENDED" and phase == "RELEASED"): health = "STALE"
            elif phase == expected: health = "ACKNOWLEDGED"
            elif phase == "NO_ADAPTER": health = "NO_ADAPTER"
            elif phase == "ERROR": health = "ERROR"
            else: health = "MISMATCH"
            result[r["device_id"]] = {
                "exam_id":r["exam_id"],"exam_revision":r["exam_revision"],
                "revision":rev,"mode":mode,"expires_at":r["expires_at"] if mode == "VERIFY" else None,
                "health":health,"phase":phase,"detail":r["report_detail"],"reported_at":r["reported_at"],
                "report_age":age
            }
        return result,logs


class AgentReporter:
    """Rate-limit unchanged reports; permission enforcement is not dependent on reporting."""
    def __init__(self):
        self.last = None
        self.last_time = 0.0

    def send(self, client, command, error=None):
        if not command or command.get("state") not in ("ACTIVE","ENDED"):
            return
        try:
            state = command["state"]
            identity = (command["exam_id"],command["exam_revision"],
                       command.get("bluetooth_revision",0),command.get("mode"),str(error or ""))
            if identity == self.last and time.monotonic()-self.last_time < 10:
                return
            from . import lockdown
            if error:
                phase,detail = "ERROR",str(error)
            elif state == "ENDED":
                if lockdown.load_backup() is None:
                    phase,detail = "RELEASED","No pending Bluetooth backup; restoration complete or no state was changed."
                else:
                    phase,detail = "ERROR","Bluetooth restoration still pending."
            else:
                devices = lockdown.discover()
                codes = [d["problem_code"] for d in devices]
                if not devices: phase = "NO_ADAPTER"
                elif all(c == 22 for c in codes): phase = "BLOCKED"
                elif all(c == 0 for c in codes): phase = "ENABLED"
                else: phase = "ERROR"
                detail = "; ".join(str(d["name"])+": "+str(d["problem_code"]) for d in devices) or "No supported present Bluetooth adapter detected."
                detail = "PnP readback only. "+detail
            detail = ("".join(c if c.isprintable() else " " for c in detail)[:500] or "Unknown error")
            payload = {"exam_id":command["exam_id"],"exam_revision":command["exam_revision"],
                       "bluetooth_revision":command.get("bluetooth_revision",0),
                       "phase":phase,"detail":detail}
            result = client.post("/bluetooth/v1/report",payload)
            if result.get("status") in ("recorded","stale"):
                self.last = identity
                self.last_time = time.monotonic()
        except Exception as exc:
            print("BLUETOOTH REPORT ERROR:",exc,flush=True)
