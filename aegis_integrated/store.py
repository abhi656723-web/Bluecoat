"""Revisioned Bluetooth permission, challenge and telemetry store; same exam DB."""
import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from aegis_usb_v2.protocol import exam_id

KINDS = ("mouse", "keyboard", "earbuds")
ACCESS = ("WINDOW", "TEST", "SUPERVISED", "OPEN")
PHASES = ("IDLE","BLOCKED","NO_ADAPTER","WINDOW_ENABLED","TEST_RUNNING",
          "SUPERVISED_ENABLED","OPEN_ENABLED","SUSPENDED","ERROR","RELEASED")

def bounded(value, limit=500):
    if not isinstance(value,str) or not value or len(value)>limit or not value.isprintable():
        raise ValueError("Invalid text field")
    return value

def clean(value, limit=500):
    return ("".join(c if c.isprintable() else " " for c in str(value))[:limit] or "—")

def json_dict(value, limit=50000):
    if not isinstance(value,dict) or len(json.dumps(value))>limit:
        raise ValueError("Invalid telemetry")
    return value

class IntegratedStore:
    def __init__(self,path):
        self.path=Path(path)
        with self.db() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS integrated_bt_policy (
              device_id TEXT PRIMARY KEY, exam_id TEXT NOT NULL, revision INTEGER NOT NULL,
              mode TEXT NOT NULL, expires REAL, params TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS integrated_bt_report (
              device_id TEXT PRIMARY KEY, exam_id TEXT, exam_revision INTEGER NOT NULL,
              bt_revision INTEGER NOT NULL, phase TEXT NOT NULL, detail TEXT NOT NULL,
              inventory TEXT NOT NULL, observed REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS integrated_bt_result (
              device_id TEXT NOT NULL, exam_id TEXT NOT NULL, request_id TEXT NOT NULL,
              kind TEXT NOT NULL, target TEXT NOT NULL, address TEXT NOT NULL,
              status TEXT NOT NULL, detail TEXT NOT NULL, baseline TEXT NOT NULL,
              received REAL NOT NULL, PRIMARY KEY(device_id,exam_id,request_id)
            );
            CREATE TABLE IF NOT EXISTS integrated_bt_audit (
              seq INTEGER PRIMARY KEY AUTOINCREMENT, occurred REAL NOT NULL,
              device_id TEXT NOT NULL, exam_id TEXT, action TEXT NOT NULL, detail TEXT NOT NULL
            );""")
    @contextmanager
    def db(self):
        db=sqlite3.connect(self.path,timeout=8)
        db.row_factory=sqlite3.Row
        try:
            with db: yield db
        finally: db.close()

    def audit(self,db,device,session,action,detail):
        db.execute("INSERT INTO integrated_bt_audit(occurred,device_id,exam_id,action,detail) VALUES(?,?,?,?,?)",
                   (time.time(),device,session,clean(action,80),clean(detail,500)))

    def _command(self,db,device):
        exam=db.execute("SELECT exam_id,revision,state FROM commands WHERE device_id=?",(device,)).fetchone()
        if not exam: return {"state":"IDLE","exam_id":None,"exam_revision":0,"bt_revision":0,"mode":"IDLE","expires":None,"params":{}}
        out={"state":exam["state"],"exam_id":exam["exam_id"],"exam_revision":exam["revision"],
             "bt_revision":0,"mode":"ENDED" if exam["state"]=="ENDED" else "BLOCKED","expires":None,"params":{}}
        if exam["state"]!="ACTIVE": return out
        row=db.execute("SELECT * FROM integrated_bt_policy WHERE device_id=? AND exam_id=?",(device,exam["exam_id"])).fetchone()
        if row:
            out["bt_revision"]=row["revision"]
            if row["mode"]=="BLOCKED" or (row["expires"] is not None and row["expires"]>time.time()):
                out.update(mode=row["mode"],expires=row["expires"],params=json.loads(row["params"]))
        return out

    def command(self,device):
        with self.db() as db:
            return self._command(db,device)

    def _set(self,db,device,session,mode,duration,params):
        cmd=self._command(db,device)
        if cmd["state"]!="ACTIVE" or cmd["exam_id"]!=session:
            raise ValueError(device+": not in the requested active exam.")
        rev=cmd["bt_revision"]+1
        expires=time.time()+duration if mode in ACCESS else None
        db.execute("""INSERT INTO integrated_bt_policy VALUES(?,?,?,?,?,?)
            ON CONFLICT(device_id) DO UPDATE SET exam_id=excluded.exam_id,revision=excluded.revision,
            mode=excluded.mode,expires=excluded.expires,params=excluded.params""",
            (device,session,rev,mode,expires,json.dumps(params)))
        self.audit(db,device,session,"TEACHER "+mode,
                   "Revision "+str(rev)+ ((" | "+str(params.get("kind",""))+" | "+str(params.get("target",""))) if params else ""))
        return rev

    def bulk(self,session,devices,mode,duration):
        session=exam_id(session)
        if mode not in ("BLOCKED","WINDOW","OPEN"): raise ValueError("Unsupported bulk action")
        if not isinstance(devices,list) or not 1<=len(devices)<=400: raise ValueError("Select 1–400 devices")
        devices=list(dict.fromkeys(bounded(d,200) for d in devices))
        if type(duration) is not int or not 15<=duration<=180: raise ValueError("Duration must be 15–180 seconds")
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            for device in devices: self._set(db,device,session,mode,duration,{})
        return {"updated":len(devices),"mode":mode}

    def request(self,session,device,kind,target):
        session=exam_id(session); device=bounded(device,200);target=bounded(target,300)
        if kind not in KINDS: raise ValueError("Invalid peripheral category")
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            cmd=self._command(db,device)
            row=db.execute("SELECT * FROM integrated_bt_report WHERE device_id=?",(device,)).fetchone()
            if cmd["state"]!="ACTIVE" or cmd["exam_id"]!=session or cmd["mode"]!="WINDOW":
                raise ValueError("Prepare a verification window first.")
            if not row or row["exam_id"]!=session or row["exam_revision"]!=cmd["exam_revision"] or row["bt_revision"]!=cmd["bt_revision"] or time.time()-row["observed"]>45 or row["phase"]!="WINDOW_ENABLED":
                raise ValueError("Wait for fresh Bluetooth discovery from the student agent.")
            inv=json.loads(row["inventory"])
            if not inv.get("bt_ok"): raise ValueError("Connected-device discovery is unavailable.")
            if not all(isinstance(inv.get(k),list) for k in ("peripherals","connected","paired")) or not all(isinstance(x,str) for k in ("connected","paired") for x in inv[k]):
                raise ValueError("Invalid device inventory.")
            match=next((x for x in inv["peripherals"] if isinstance(x,dict) and x.get("pnp_id")==target and x.get("connected") is True and x.get("address") in inv["connected"]),None)
            if not match or not match.get("address"):
                raise ValueError("Select an explicitly connected and mapped Bluetooth peripheral.")
            req=str(uuid.uuid4())
            params={"request_id":req,"kind":kind,"target":target,"address":bounded(match["address"],20),
                    "container":str(match.get("container") or "")[:80],
                    "baseline":inv.get("paired",[])}
            if kind=="earbuds" and not params["container"]: raise ValueError("Selected audio device lacks a container identity.")
            self._set(db,device,session,"TEST",180,params)
        return {"message":"Challenge requested. Watch the student computer.","request_id":req}

    def approve(self,session,device,request_id,duration):
        session=exam_id(session); request_id=exam_id(request_id);device=bounded(device,200)
        if type(duration) is not int or not 15<=duration<=300: raise ValueError("Duration must be 15–300 seconds.")
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            cmd=self._command(db,device)
            if cmd["state"]!="ACTIVE" or cmd["exam_id"]!=session or cmd["mode"]!="BLOCKED":
                raise ValueError("Wait for the verification to finish and Bluetooth to re-lock.")
            report=db.execute("SELECT * FROM integrated_bt_report WHERE device_id=?",(device,)).fetchone()
            if not report or report["phase"]!="BLOCKED" or time.time()-report["observed"]>45 or any(report[k]!=cmd[k] for k in ("exam_id","exam_revision","bt_revision")):
                raise ValueError("Wait for a fresh radio lockdown acknowledgement.")
            row=db.execute("SELECT * FROM integrated_bt_result WHERE device_id=? AND exam_id=? AND request_id=?",
                           (device,session,request_id)).fetchone()
            if not row or row["status"]!="PASS": raise ValueError("A passed challenge in this exam is required.")
            latest=db.execute("SELECT request_id FROM integrated_bt_result WHERE device_id=? AND exam_id=? ORDER BY received DESC LIMIT 1",(device,session)).fetchone()
            if latest["request_id"]!=request_id or time.time()-row["received"]>300:
                raise ValueError("Verification is not recent; run a fresh challenge.")
            params={"request_id":request_id,"kind":row["kind"],"target":row["target"],
                    "address":row["address"],"baseline":json.loads(row["baseline"])}
            self._set(db,device,session,"SUPERVISED",duration,params)
        return {"message":"Time-limited monitored access requested; not profile-level isolation."}

    def result(self,device,data):
        session=exam_id(data.get("exam_id")); req=exam_id(data.get("request_id"))
        detail=bounded(data.get("detail"),500); status=data.get("status")
        if status not in ("PASS","FAIL"): raise ValueError("Invalid result")
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            old=db.execute("SELECT 1 FROM integrated_bt_result WHERE device_id=? AND exam_id=? AND request_id=?",(device,session,req)).fetchone()
            if old: return {"status":"duplicate"}
            cmd=self._command(db,device); p=cmd["params"]
            # A late or revoked challenge cannot create authorization.
            if cmd["state"]!="ACTIVE" or cmd["exam_id"]!=session or cmd["mode"]!="TEST" or p.get("request_id")!=req or data.get("bt_revision")!=cmd["bt_revision"]:
                return {"status":"stale"}
            db.execute("INSERT INTO integrated_bt_result VALUES(?,?,?,?,?,?,?,?,?,?)",
                       (device,session,req,p["kind"],p["target"],p["address"],status,detail,
                        json.dumps(p.get("baseline",[])),time.time()))
            self.audit(db,device,session,"CHALLENGE "+status,detail)
            self._set(db,device,session,"BLOCKED",30,{})
        return {"status":"recorded"}

    def report(self,device,data):
        phase=data.get("phase"); detail=bounded(data.get("detail"),500)
        if phase not in PHASES: raise ValueError("Invalid enforcement report")
        inv=json_dict(data.get("inventory"))
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            cmd=self._command(db,device)
            if any(data.get(k)!=cmd[k] for k in ("exam_id","exam_revision","bt_revision")):
                return {"status":"stale"}
            if phase=="RELEASED" and cmd["state"]!="ENDED": raise ValueError("Unrequested release")
            if phase=="IDLE" and cmd["state"]!="IDLE": raise ValueError("Unexpected idle")
            old=db.execute("SELECT * FROM integrated_bt_report WHERE device_id=?",(device,)).fetchone()
            db.execute("""INSERT INTO integrated_bt_report VALUES(?,?,?,?,?,?,?,?)
                 ON CONFLICT(device_id) DO UPDATE SET exam_id=excluded.exam_id,exam_revision=excluded.exam_revision,
                 bt_revision=excluded.bt_revision,phase=excluded.phase,detail=excluded.detail,
                 inventory=excluded.inventory,observed=excluded.observed""",
                 (device,cmd["exam_id"],cmd["exam_revision"],cmd["bt_revision"],phase,detail,json.dumps(inv),time.time()))
            if not old or any(old[k]!=v for k,v in (("exam_id",cmd["exam_id"]),("exam_revision",cmd["exam_revision"]),("bt_revision",cmd["bt_revision"]),("phase",phase),("detail",detail))):
                self.audit(db,device,cmd["exam_id"],"AGENT "+phase,detail)
        return {"status":"recorded"}

    def snapshot(self,devices):
        now=time.time(); result={}
        with self.db() as db:
            db.execute("BEGIN")
            reports={r["device_id"]:r for r in db.execute("SELECT * FROM integrated_bt_report")}
            results={}
            for r in db.execute("SELECT * FROM integrated_bt_result ORDER BY received DESC"):
                results.setdefault((r["device_id"],r["exam_id"]),dict(r))
            for device in devices:
                cmd=self._command(db,device); r=reports.get(device); mode=cmd["mode"]
                expect={"IDLE":"IDLE","BLOCKED":"BLOCKED","ENDED":"RELEASED","WINDOW":"WINDOW_ENABLED",
                        "TEST":"TEST_RUNNING","SUPERVISED":"SUPERVISED_ENABLED","OPEN":"OPEN_ENABLED"}[mode]
                current=r and all(r[k]==cmd[k] for k in ("exam_id","exam_revision","bt_revision"))
                phase=r["phase"] if r else None
                if not current: health="PENDING"
                elif now-r["observed"]>45 and not (mode=="ENDED" and phase=="RELEASED"): health="STALE"
                elif phase==expect: health="ACKNOWLEDGED"
                elif phase=="NO_ADAPTER": health="NO_ADAPTER"
                elif phase in ("ERROR","SUSPENDED"): health=phase
                else: health="MISMATCH"
                result[device]={**cmd,"revision":cmd["bt_revision"],"expires_at":cmd["expires"],
                                "health":health,"phase":phase,"detail":r["detail"] if r else "",
                                "reported_at":r["observed"] if r else None,
                                "report_age":max(0,now-r["observed"]) if r else None,
                                "inventory":json.loads(r["inventory"]) if r else {},
                                "result":results.get((device,cmd["exam_id"]))}
            logs=[dict(r) for r in db.execute("SELECT * FROM integrated_bt_audit ORDER BY seq DESC LIMIT 150")]
        return result,logs
