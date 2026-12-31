"""Revisioned teacher policies and verified-report matching, in existing exam DB."""
from contextlib import contextmanager
import json
import sqlite3
import time
from pathlib import Path
from aegis_usb_v2.protocol import exam_id
from .policy import MODES,DEFAULTS,trusted_hosts

PHASES=("IDLE","MONITORING","CONFIGURED","RELEASED","ERROR")
def clean(value,n=500):
    return "".join(c if c.isprintable() else " " for c in str(value))[:n] or "—"
def device_id(v):
    if not isinstance(v,str) or not v or len(v)>200 or not v.isprintable():raise ValueError("Invalid device")
    return v

class LanStore:
    def __init__(self,path):
        self.path=Path(path)
        with self.db() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS lan_v1_policy(
              device_id TEXT PRIMARY KEY,exam_id TEXT NOT NULL,revision INTEGER NOT NULL,
              mode TEXT NOT NULL, trusted TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS lan_v1_report(
              device_id TEXT PRIMARY KEY,exam_id TEXT,exam_revision INTEGER NOT NULL,lan_revision INTEGER NOT NULL,
              phase TEXT NOT NULL,detail TEXT NOT NULL,inventory TEXT NOT NULL,observed REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS lan_v1_audit(
              seq INTEGER PRIMARY KEY AUTOINCREMENT,occurred REAL NOT NULL,device_id TEXT NOT NULL,
              exam_id TEXT,action TEXT NOT NULL,detail TEXT NOT NULL);
            """)
    @contextmanager
    def db(self):
        db=sqlite3.connect(self.path,timeout=8);db.row_factory=sqlite3.Row
        try:
            with db:yield db
        finally:db.close()
    def audit(self,db,d,e,action,detail):
        db.execute("INSERT INTO lan_v1_audit(occurred,device_id,exam_id,action,detail) VALUES(?,?,?,?,?)",
                   (time.time(),d,e,clean(action,80),clean(detail)))
    def _command(self,db,d):
        exam=db.execute("SELECT exam_id,revision,state,policy FROM commands WHERE device_id=?",(d,)).fetchone()
        if not exam:return dict(state="IDLE",exam_id=None,exam_revision=0,lan_revision=0,mode="MONITOR",trusted=[])
        out=dict(state=exam["state"],exam_id=exam["exam_id"],exam_revision=exam["revision"],lan_revision=0,mode="MONITOR",trusted=[])
        if exam["state"]=="ENDED":return out
        if exam["state"]!="ACTIVE":raise ValueError("Invalid exam state")
        # Existing immutable exam mode is the initial network policy.
        out["mode"]=DEFAULTS[json.loads(exam["policy"])["exam_mode"]]
        row=db.execute("SELECT * FROM lan_v1_policy WHERE device_id=? AND exam_id=?",(d,exam["exam_id"])).fetchone()
        if row:out.update(lan_revision=row["revision"],mode=row["mode"],trusted=json.loads(row["trusted"]))
        return out
    def command(self,d):
        with self.db() as db:return self._command(db,d)
    def bulk(self,session,devices,mode,trusted):
        session=exam_id(session)
        if not isinstance(devices,list) or not 1<=len(devices)<=400:raise ValueError("Select 1–400 computers in the same active exam.")
        devices=list(dict.fromkeys(device_id(d) for d in devices))
        if mode not in MODES:raise ValueError("Invalid LAN policy mode.")
        trusted=trusted_hosts(trusted)
        if mode in ("CLOSED_BOOK","MONITOR") and trusted:raise ValueError("Trusted IP exceptions apply only to restricted/open mode.")
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            for d in devices:
                cmd=self._command(db,d)
                if cmd["state"]!="ACTIVE" or cmd["exam_id"]!=session:raise ValueError(d+": not in this active exam.")
                rev=cmd["lan_revision"]+1
                db.execute("""INSERT INTO lan_v1_policy VALUES(?,?,?,?,?)
                  ON CONFLICT(device_id) DO UPDATE SET exam_id=excluded.exam_id,revision=excluded.revision,mode=excluded.mode,trusted=excluded.trusted""",
                           (d,session,rev,mode,json.dumps(trusted)))
                self.audit(db,d,session,"TEACHER "+mode,"Revision "+str(rev)+" | trusted IPs: "+(", ".join(trusted) or "none"))
        return {"updated":len(devices),"mode":mode}
    def report(self,d,data):
        phase=data.get("phase")
        if phase not in PHASES:raise ValueError("Invalid LAN phase")
        for k in ("exam_revision","lan_revision"):
            if type(data.get(k)) is not int or data[k]<0:raise ValueError("Invalid revision")
        inv=data.get("inventory")
        if not isinstance(inv,dict) or len(json.dumps(inv))>55000:raise ValueError("Invalid inventory")
        detail=clean(data.get("detail"))
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            cmd=self._command(db,d)
            if any(data.get(k)!=cmd[k] for k in ("exam_id","exam_revision","lan_revision")):return {"status":"stale"}
            expected="IDLE" if cmd["state"]=="IDLE" else "RELEASED" if cmd["state"]=="ENDED" else "MONITORING" if cmd["mode"]=="MONITOR" else "CONFIGURED"
            if phase not in (expected,"ERROR"):raise ValueError("Unexpected report phase")
            old=db.execute("SELECT * FROM lan_v1_report WHERE device_id=?",(d,)).fetchone()
            db.execute("""INSERT INTO lan_v1_report VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET
                exam_id=excluded.exam_id,exam_revision=excluded.exam_revision,lan_revision=excluded.lan_revision,phase=excluded.phase,
                detail=excluded.detail,inventory=excluded.inventory,observed=excluded.observed""",
                       (d,cmd["exam_id"],cmd["exam_revision"],cmd["lan_revision"],phase,detail,json.dumps(inv),time.time()))
            if not old or any(old[k]!=v for k,v in (("exam_id",cmd["exam_id"]),("exam_revision",cmd["exam_revision"]),("lan_revision",cmd["lan_revision"]),("phase",phase),("detail",detail))):
                self.audit(db,d,cmd["exam_id"],"AGENT "+phase,detail)
            previous=json.loads(old["inventory"]) if old else {}
            if old and inv.get("network_key") and previous.get("network_key")!=inv.get("network_key"):
                self.audit(db,d,cmd["exam_id"],"NETWORK CHANGE","Interface, address or on-link route inventory changed; possible network switch, not confirmed hotspot.")
            if inv.get("drift_repaired") and not previous.get("drift_repaired"):
                self.audit(db,d,cmd["exam_id"],"FIREWALL RECONFIGURED","Rule configuration changed or drift was repaired; recheck real traffic.")
            if inv.get("tcp_denied_count",0) and previous.get("tcp_denied_count")!=inv.get("tcp_denied_count"):
                self.audit(db,d,cmd["exam_id"],"REVIEW CONNECTIONS",clean(inv.get("tcp_denied_count"))+" established TCP entries conflict with planned deny addresses; not proof of data transfer.")
        return {"status":"recorded"}
    def snapshot(self,devices):
        now=time.time();result={}
        with self.db() as db:
            db.execute("BEGIN")
            reports={r["device_id"]:r for r in db.execute("SELECT * FROM lan_v1_report")}
            for d in devices:
                cmd=self._command(db,d);r=reports.get(d)
                current=r and all(r[k]==cmd[k] for k in ("exam_id","exam_revision","lan_revision"))
                phase=r["phase"] if r else None;age=max(0,now-r["observed"]) if r else None
                health="PENDING" if not current else "STALE" if age>60 and not (cmd["state"]=="ENDED" and phase=="RELEASED") else "ERROR" if phase=="ERROR" else "ACKNOWLEDGED"
                result[d]={**cmd,"phase":phase,"health":health,"report_age":age,"reported_at":r["observed"] if r else None,
                           "detail":r["detail"] if r else "", "inventory":json.loads(r["inventory"]) if r else {}}
            audit=[dict(r) for r in db.execute("SELECT * FROM lan_v1_audit ORDER BY seq DESC LIMIT 200")]
        return result,audit
