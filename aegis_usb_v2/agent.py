"""Native Windows USB pilot agent: pull policy, apply, detect, queue, report."""
import argparse
import ctypes
import json
import platform
import socket
import sqlite3
import ssl
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from contextlib import closing
from .lifecycle import Lifecycle
from .windows import WindowsAdapter
from .transport import route_ip, server_parts, routed_post

def now():
    return datetime.now(timezone.utc).isoformat()

class Outbox:
    def __init__(self, file):
        self.file = file
        with closing(sqlite3.connect(file)) as db:
            db.execute("CREATE TABLE IF NOT EXISTS outbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE, body TEXT NOT NULL)")
            db.commit()

    def add(self, event):
        with closing(sqlite3.connect(self.file)) as db:
            db.execute("INSERT INTO outbox(event_id,body) VALUES(?,?)",(event["event_id"],json.dumps(event)))
            db.commit()

    def pending(self):
        with closing(sqlite3.connect(self.file)) as db:
            return [json.loads(row[0]) for row in db.execute("SELECT body FROM outbox ORDER BY seq LIMIT 20")]

    def delivered(self, event_id):
        with closing(sqlite3.connect(self.file)) as db:
            db.execute("DELETE FROM outbox WHERE event_id=?",(event_id,))
            db.commit()

class Client:
    def __init__(self, server, pki, device, connect_ip=None):
        if not server.startswith("https://"):
            raise ValueError("HTTPS required")
        self.server = server.rstrip("/")
        server_parts(self.server)
        self.connect_ip = route_ip(connect_ip) if connect_ip is not None else None
        self.device = device
        self.context = ssl.create_default_context(cafile=str(pki/"ca.crt"))
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(str(pki/"device.crt"),str(pki/"device.key"))

    def post(self,path,data):
        body = json.dumps(data).encode()
        if self.connect_ip is not None:
            result = json.loads(routed_post(self.server,self.connect_ip,self.context,path,body))
        else:
            request = urllib.request.Request(self.server+path,data=body,
                                             headers={"Content-Type":"application/json"},method="POST")
            with urllib.request.urlopen(request,context=self.context,timeout=4) as response:
                result = json.loads(response.read())
        if result.get("device_id") != self.device:
            raise RuntimeError("Unexpected authenticated device identity")
        return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server",default="https://192.168.112.1:8000")
    parser.add_argument("--connect-ip",help="Explicit teacher transport IP; TLS still verifies --server identity.")
    parser.add_argument("--device",default="LAB-PC-WIN-001")
    parser.add_argument("--pki",type=Path,default=Path.home()/"aegis-pki"/"windows-student")
    parser.add_argument("--data",type=Path,default=Path.home()/"aegis-pki"/"usb-v2-client")
    args=parser.parse_args()
    if platform.system() != "Windows":
        raise SystemExit("Native Windows required; do not run in WSL")
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise SystemExit("Run in administrator Git Bash, same test Windows account")
    legacy=Path.home()/"aegis-pki"
    if (legacy/"usb_policy_backup.json").exists() or (legacy/"student_exam_state.json").exists():
        raise SystemExit("Old USB test/session still has a backup/marker. End and restore with the old agent first.")
    args.data.mkdir(parents=True,exist_ok=True)
    adapter=WindowsAdapter()
    lifecycle=Lifecycle(args.data,adapter)
    outbox=Outbox(args.data/"outbox.db")
    client=Client(args.server,args.pki,args.device,args.connect_ip)
    previous={}
    previous_exam=None
    last_log=None
    last_poll=0.0
    last_scan=0.0

    def log_once(message):
        nonlocal last_log
        if message != last_log:
            print(message,flush=True)
            last_log=message

    def queue(session,kind,device,decision):
        name=str(device)[:200]
        name="".join(ch if ch.isprintable() else "?" for ch in name) or "Unknown device"
        event={"event_id":str(uuid.uuid4()),"exam_id":session,"event_type":kind,
               "peripheral":name,"decision":decision,"occurred_at":now(),
               "enforcement":"CONFIGURED_UNVERIFIED" if lifecycle.configured() else "NOT_VERIFIED"}
        outbox.add(event)
        print("QUEUED",kind,name,decision,flush=True)

    print("AEGIS USB v2 agent:",args.device,flush=True)
    print("Ctrl+C stops monitoring but does not release an active exam.",flush=True)
    try:
        while True:
            # Enforce persisted state even before contacting a teacher.
            local = lifecycle.load()
            if local and local["phase"] in ("applying","applied"):
                try:
                    drift=lifecycle.enforce_cached()
                    if drift:
                        queue(local["exam_id"],"POLICY_DRIFT","Removable disk policy","POLICY_DRIFT")
                except Exception as error:
                    log_once("LOCAL POLICY ERROR: "+str(error))

            if time.monotonic()-last_poll >= 5:
                last_poll=time.monotonic()
                try:
                    command=client.post("/usb/v2/policy",{"hostname":socket.gethostname()})
                    try:
                        phase=lifecycle.handle(command)
                        detail=("Registry values match; physical access test still required."
                                if phase=="CONFIGURED_UNVERIFIED" else
                                "Release acknowledged; prior values restored if applied.")
                    except Exception as error:
                        phase="ERROR"
                        detail=str(error)[:500] or "Policy error"
                    if phase and command.get("exam_id") and command.get("revision"):
                        safe_detail="".join(ch if ch.isprintable() else " " for ch in detail)
                        client.post("/usb/v2/report",{"exam_id":command["exam_id"],
                                    "revision":command["revision"],"phase":phase,"detail":safe_detail})
                        log_once(phase+": "+safe_detail)
                    elif phase=="ERROR":
                        log_once("STATE ERROR: "+detail)
                    else:
                        log_once("IDLE — no active USB exam")
                    for event in outbox.pending():
                        result=client.post("/usb/v2/events",event)
                        if result.get("status") in ("recorded","duplicate"):
                            outbox.delivered(event["event_id"])
                            print("DELIVERED",event["event_type"],event["peripheral"],flush=True)
                        else:
                            break
                except Exception as error:
                    log_once("Teacher connection unavailable: "+str(error)+" | no release")

            if time.monotonic()-last_scan >= 2:
                last_scan=time.monotonic()
                local=lifecycle.load()
                if local and local["phase"] in ("applying","applied"):
                    session=local["exam_id"]
                    if previous_exam!=session:
                        previous={}
                        previous_exam=session
                    try:
                        current=adapter.scan()
                        for key,disk in current.items():
                            if key not in previous:
                                decision=("SYSTEM_DEVICE_REVIEW" if disk["IsBoot"] or disk["IsSystem"]
                                          else "RESTRICTION_REQUIRED")
                                queue(session,"USB_CONNECTED",disk["FriendlyName"],decision)
                        for key,disk in previous.items():
                            if key not in current:
                                queue(session,"USB_REMOVED",disk["FriendlyName"],"REMOVED")
                        previous=current
                    except Exception as error:
                        log_once("DETECTION ERROR: "+str(error))
                else:
                    previous={}
                    previous_exam=None
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nAgent stopped. No policy release performed.",flush=True)

if __name__ == "__main__":
    main()
