"""A08 heartbeat, connection episodes, post-reconnect revision checks and bounded test outages."""
import json
import sqlite3
import time
import uuid
from datetime import datetime
from contextlib import contextmanager
from pathlib import Path
from aegis_integrated.store import IntegratedStore
from aegis_lan.store import LanStore

TIMEOUT=18
def safe(v,n=350):return "".join(c if c.isprintable() else " " for c in str(v))[:n] or "—"
def uid(v):
    if not isinstance(v,str) or len(v)!=36 or str(uuid.UUID(v))!=v:raise ValueError("Invalid event ID.")
    return v
def stamp(v):
    try:return datetime.fromisoformat(v).timestamp() if isinstance(v,str) else float(v)
    except (ValueError,TypeError,OverflowError):return None
def valid_local(obj):
    if not isinstance(obj,dict) or len(json.dumps(obj))>3800:raise ValueError("Invalid local cache evidence")
    out={}
    for k in ("USB","Bluetooth","LAN"):
        item=obj.get(k)
        if not isinstance(item,dict):raise ValueError("Missing cache evidence")
        out[k]={a:safe(item.get(a,"—"),80) for a in ("phase","exam_id","exam_revision","module_revision","mode")}
    return out

class ReconnectStore:
    def __init__(self,path,clock=time.time):
        self.path=Path(path);self.clock=clock
        self.bt=IntegratedStore(path);self.lan=LanStore(path)
        with self.db() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS a08_peer (
              device_id TEXT PRIMARY KEY,instance TEXT NOT NULL,last_seen REAL NOT NULL,
              connected_since REAL NOT NULL,offline_since REAL,reconnects INTEGER NOT NULL,
              cache TEXT NOT NULL,sync_key TEXT,last_sync REAL);
            CREATE TABLE IF NOT EXISTS a08_outage (
              device_id TEXT NOT NULL,event_id TEXT NOT NULL,received REAL NOT NULL,
              duration REAL NOT NULL,attempts INTEGER NOT NULL,reason TEXT NOT NULL,cache TEXT NOT NULL,
              PRIMARY KEY(device_id,event_id));
            CREATE TABLE IF NOT EXISTS a08_test (
              device_id TEXT PRIMARY KEY,started REAL NOT NULL,expires REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS a08_usb_pull (
              device_id TEXT PRIMARY KEY,observed REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS a08_audit (
              seq INTEGER PRIMARY KEY AUTOINCREMENT,device_id TEXT NOT NULL,occurred REAL NOT NULL,
              event TEXT NOT NULL,detail TEXT NOT NULL);
            """)
    @contextmanager
    def db(self):
        db=sqlite3.connect(self.path,timeout=8);db.row_factory=sqlite3.Row
        try:
            with db:yield db
        finally:db.close()
    def audit(self,db,d,event,detail,now):
        db.execute("INSERT INTO a08_audit(device_id,occurred,event,detail) VALUES(?,?,?,?)",(d,now,safe(event,80),safe(detail)))
    def _sweep(self,db,now):
        for r in db.execute("SELECT device_id,last_seen FROM a08_peer WHERE offline_since IS NULL AND last_seen<=?",(now-TIMEOUT,)).fetchall():
            db.execute("UPDATE a08_peer SET offline_since=? WHERE device_id=?",(r["last_seen"]+TIMEOUT,r["device_id"]))
            self.audit(db,r["device_id"],"HEARTBEAT LOST","No accepted A08 heartbeat for at least 18 seconds. Physical network state and enforcement are not independently verified.",now)
        for r in db.execute("SELECT device_id FROM a08_test WHERE expires<=?",(now,)).fetchall():
            db.execute("DELETE FROM a08_test WHERE device_id=?",(r["device_id"],))
            self.audit(db,r["device_id"],"TEST EXPIRED","Simulated outage ended automatically; awaiting authenticated reconnect.",now)
    def sweep(self):
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE");self._sweep(db,self.clock())
    def blocked(self,d):
        with self.db() as db:
            r=db.execute("SELECT expires FROM a08_test WHERE device_id=?",(d,)).fetchone()
            return bool(r and r["expires"]>self.clock())
    def note_usb_idle(self,d):
        with self.db() as db:
            db.execute("INSERT INTO a08_usb_pull VALUES(?,?) ON CONFLICT(device_id) DO UPDATE SET observed=excluded.observed",(d,self.clock()))
    def test(self,d,action,duration=45):
        now=self.clock()
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE");self._sweep(db,now)
            if action=="stop":
                r=db.execute("DELETE FROM a08_test WHERE device_id=?",(d,))
                if r.rowcount:self.audit(db,d,"TEST CANCELLED","Teacher restored simulated communication.",now)
                return {"message":"Simulated outage lifted. Await authenticated reconnect."}
            if action!="start" or type(duration) is not int or duration not in (30,45,60):
                raise ValueError("Choose a 30, 45 or 60 second test.")
            peer=db.execute("SELECT * FROM a08_peer WHERE device_id=?",(d,)).fetchone()
            if not peer or peer["offline_since"] is not None:raise ValueError("Wait for an authenticated A08 heartbeat.")
            cmd=db.execute("SELECT state FROM commands WHERE device_id=?",(d,)).fetchone()
            if not cmd or cmd["state"]!="ACTIVE":raise ValueError("Start an authorized mock exam first.")
            if db.execute("SELECT 1 FROM a08_test WHERE device_id=?",(d,)).fetchone():raise ValueError("A simulated outage is already running.")
            # Independent healthy USB and LAN reports are required; Bluetooth can still be
            # under development, so its review is shown separately rather than hidden.
            status=self._status(db,d,peer,now)
            if any(status["modules"][k]["status"]!="CURRENT" for k in ("USB","LAN")):
                raise ValueError("Wait for current USB and LAN readback before simulating the outage.")
            db.execute("INSERT INTO a08_test VALUES(?,?,?)",(d,now,now+duration))
            self.audit(db,d,"TEST START","Teacher simulated loss of all authenticated student API responses for "+str(duration)+" seconds; physical adapter unchanged.",now)
            return {"message":"Simulated outage started; auto-restores in "+str(duration)+" seconds."}
    def _outage(self,db,d,event,now):
        if event is None:return False
        if not isinstance(event,dict):raise ValueError("Invalid outage")
        eid=uid(event.get("event_id"));seconds=event.get("duration");attempts=event.get("attempts")
        if type(seconds) not in (int,float) or not 0<=seconds<=31536000 or type(attempts) is not int or not 1<=attempts<=10000000:raise ValueError("Invalid outage duration/count")
        cache=valid_local(event.get("cache"))
        row=db.execute("INSERT OR IGNORE INTO a08_outage VALUES(?,?,?,?,?,?,?)",(d,eid,now,seconds,attempts,safe(event.get("reason")),json.dumps(cache)))
        if row.rowcount:self.audit(db,d,"CLIENT OUTAGE JOURNAL",f"Client reported {seconds:.1f}s without accepted heartbeat, {attempts} attempts; cached state evidence received.",now)
        return bool(row.rowcount)
    def heartbeat(self,d,data):
        inst=uid(data.get("instance"));cache=valid_local(data.get("cache"));now=self.clock()
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE");self._sweep(db,now)
            # Test is checked here too to avoid race with server dispatch.
            sim=db.execute("SELECT expires FROM a08_test WHERE device_id=?",(d,)).fetchone()
            if sim and sim["expires"]>now:return {"status":"simulated_outage"}
            old=db.execute("SELECT * FROM a08_peer WHERE device_id=?",(d,)).fetchone()
            event_new=self._outage(db,d,data.get("outage"),now)
            changed=old is None or old["offline_since"] is not None or old["instance"]!=inst or event_new
            since=now if changed else old["connected_since"]
            cnt=0 if old is None else old["reconnects"]+int(changed)
            if changed:
                self.audit(db,d,"AUTHENTICATED FIRST CONTACT" if old is None else "AUTHENTICATED RECONNECT",
                           "Certificate registry accepted the device. Waiting for post-contact module reports.",now)
            db.execute("""INSERT INTO a08_peer VALUES(?,?,?,?,?,?,?,?,?)
            ON CONFLICT(device_id) DO UPDATE SET instance=excluded.instance,last_seen=excluded.last_seen,connected_since=excluded.connected_since,
            offline_since=NULL,reconnects=excluded.reconnects,cache=excluded.cache,sync_key=excluded.sync_key,last_sync=excluded.last_sync""",
            (d,inst,now,since,None,cnt,json.dumps(cache),None if changed else old["sync_key"],None if changed else old["last_sync"]))
            row=db.execute("SELECT * FROM a08_peer WHERE device_id=?",(d,)).fetchone()
            out=self._status(db,d,row,now);self._sync_audit(db,d,row,out,now)
            return {"status":"authenticated","connection":out["state"],"sync":out["sync"],"expected":out["expected"]}
    def _status(self,db,d,peer,now):
        c=db.execute("SELECT * FROM commands WHERE device_id=?",(d,)).fetchone()
        bt=self.bt._command(db,d);lan=self.lan._command(db,d)
        br=db.execute("SELECT * FROM integrated_bt_report WHERE device_id=?",(d,)).fetchone()
        lr=db.execute("SELECT * FROM lan_v1_report WHERE device_id=?",(d,)).fetchone()
        test=db.execute("SELECT expires FROM a08_test WHERE device_id=?",(d,)).fetchone()
        episode=db.execute("SELECT * FROM a08_outage WHERE device_id=? ORDER BY received DESC LIMIT 1",(d,)).fetchone()
        offline=peer is not None and (peer["offline_since"] is not None or now-peer["last_seen"]>=TIMEOUT)
        since=peer["connected_since"] if peer else now
        st=c["state"] if c else "IDLE";eid=c["exam_id"] if c else None;rev=c["revision"] if c else 0
        # Report timestamps are receipt times from the server, not client clocks.
        def assess(observed,phase,expected,current,limit,expected_rev,actual_rev):
            age=max(0,now-observed) if observed is not None else None
            if peer is None or offline: label="UNKNOWN_OFFLINE"
            elif not current or observed is None or observed<since or age>limit:label="WAITING"
            elif phase!=expected:label="REVIEW"
            else:label="CURRENT"
            return {"status":label,"phase":phase or "—","expected_phase":expected,"expected_revision":expected_rev,"reported_revision":actual_rev,
                    "age":age,"observed":observed}
        if c:
            um=assess(stamp(c["reported_at"]),c["phase"],"CONFIGURED_UNVERIFIED" if st=="ACTIVE" else "RELEASED",True,30,rev,rev if c["reported_at"] else None)
        else:
            p=db.execute("SELECT observed FROM a08_usb_pull WHERE device_id=?",(d,)).fetchone()
            um=assess(p["observed"] if p else None,"IDLE_PULL" if p else None,"IDLE_PULL",bool(p),30,0,0 if p else None)
        bphase={"IDLE":"IDLE","ENDED":"RELEASED","BLOCKED":"BLOCKED","WINDOW":"WINDOW_ENABLED","TEST":"TEST_RUNNING","SUPERVISED":"SUPERVISED_ENABLED","OPEN":"OPEN_ENABLED"}[bt["mode"]]
        lphase="IDLE" if st=="IDLE" else "RELEASED" if st=="ENDED" else "MONITORING" if lan["mode"]=="MONITOR" else "CONFIGURED"
        bm=assess(br["observed"] if br else None,br["phase"] if br else None,bphase,bool(br and all(br[k]==bt[k] for k in ("exam_id","exam_revision","bt_revision"))),45,bt["bt_revision"],br["bt_revision"] if br else None)
        lm=assess(lr["observed"] if lr else None,lr["phase"] if lr else None,lphase,bool(lr and all(lr[k]==lan[k] for k in ("exam_id","exam_revision","lan_revision"))),60,lan["lan_revision"],lr["lan_revision"] if lr else None)
        modules={"USB":um,"Bluetooth":bm,"LAN":lm};labels=[v["status"] for v in modules.values()]
        state="NOT_SEEN" if peer is None else "OFFLINE" if offline else "AUTHENTICATED"
        sync="UNKNOWN" if state!="AUTHENTICATED" else "REVIEW" if "REVIEW" in labels else "SYNCHRONIZED" if all(v=="CURRENT" for v in labels) else "SYNC_PENDING"
        # Idle USB contacts are only a policy fetch, not a local release readback.
        if sync=="SYNCHRONIZED" and st=="IDLE":sync="IDLE_CONTACTS_CURRENT"
        key=json.dumps([eid,rev,bt["bt_revision"],bt["mode"],lan["lan_revision"],lan["mode"]])
        last={**dict(episode),"cache":json.loads(episode["cache"])} if episode else None
        return {"state":state,"sync":sync,"sync_key":key,"last_seen":peer["last_seen"] if peer else None,
                "connected_since":since if peer else None,"last_sync":peer["last_sync"] if peer else None,
                "age":max(0,now-peer["last_seen"]) if peer else None,"reconnects":peer["reconnects"] if peer else 0,
                "offline_since":(peer["offline_since"] or peer["last_seen"]+TIMEOUT) if offline else None,
                "cache":json.loads(peer["cache"]) if peer else {}, "last_outage":last,
                "sim_until":test["expires"] if test and test["expires"]>now else None,
                "expected":{"state":st,"exam_id":eid,"exam_revision":rev,"bt_revision":bt["bt_revision"],"lan_revision":lan["lan_revision"],"bt_mode":bt["mode"],"lan_mode":lan["mode"]},"modules":modules}
    def _sync_audit(self,db,d,peer,out,now):
        if peer and out["sync"] in ("SYNCHRONIZED","IDLE_CONTACTS_CURRENT") and peer["sync_key"]!=out["sync_key"]:
            db.execute("UPDATE a08_peer SET sync_key=?,last_sync=? WHERE device_id=?",(out["sync_key"],now,d))
            self.audit(db,d,"POLICY CONTACTS CURRENT" if out["sync"]=="IDLE_CONTACTS_CURRENT" else "POLICY SYNCHRONIZED",
                       "All expected module contacts/reports are current after authenticated contact; readback is not a physical traffic or device test.",now)
            out["last_sync"]=now
    def snapshot(self,devices):
        now=self.clock();result={}
        with self.db() as db:
            db.execute("BEGIN")
            peers={r["device_id"]:r for r in db.execute("SELECT * FROM a08_peer")}
            for d in devices:result[d]=self._status(db,d,peers.get(d),now)
            logs=[dict(r) for r in db.execute("SELECT * FROM a08_audit ORDER BY seq DESC LIMIT 200")]
        return result,logs
