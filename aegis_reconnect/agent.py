"""A08 authenticated heartbeat and durable offline journal; does not modify enforcement."""
import argparse
import json
from pathlib import Path
import random
import time
import uuid
from aegis_usb_v2.agent import Client
from aegis_usb_v2.lifecycle import atomic_json
from aegis_lan.session import local_lock
from .store import safe

def local_cache(home):
    files={"USB":home/"usb-v2-client"/"session.json",
           "Bluetooth":home/"integrated-client"/"radio_session.json",
           "LAN":home/"lan-v1-client"/"session.json"}
    out={}
    for module,p in files.items():
        try:
            if not p.exists():
                out[module]={"phase":"NOT_SAVED","exam_id":"—","exam_revision":"—","module_revision":"—","mode":"—"};continue
            cur=json.loads(p.read_text(encoding="utf-8"))
            cmd=cur.get("command",cur)
            out[module]={"phase":safe(cur.get("phase","UNKNOWN"),80),
                         "exam_id":safe(cmd.get("exam_id","—"),80),
                         "exam_revision":safe(cmd.get("exam_revision",cmd.get("revision","—")),80),
                         "module_revision":safe(cmd.get("lan_revision",cur.get("last_bt_revision","—")),80),
                         "mode":safe(cmd.get("mode","USB policy" if module=="USB" else "cached radio state"),80)}
        except Exception:
            out[module]={"phase":"UNREADABLE","exam_id":"—","exam_revision":"—","module_revision":"—","mode":"—"}
    return out

class Heartbeat:
    def __init__(self,client,folder,home,clock=time.time):
        self.client,self.folder,self.home,self.clock=client,Path(folder),Path(home),clock
        self.folder.mkdir(parents=True,exist_ok=True);self.path=self.folder/"outage.json"
        self.instance=str(uuid.uuid4());self.pending=None;self.last_log=None
        if self.path.exists():
            try:
                obj=json.loads(self.path.read_text(encoding="utf-8"))
                if obj.get("device")!=client.device or obj.get("server")!=client.server:raise RuntimeError("Outage journal belongs to a different enrollment/server.")
                self.pending=obj["pending"]
            except (ValueError,KeyError) as e:raise RuntimeError("A08 outage journal is unreadable; keep it for recovery.") from e
    def log(self,msg):
        if msg!=self.last_log:print("A08 | "+msg,flush=True);self.last_log=msg
    def _save(self):
        atomic_json(self.path,{"device":self.client.device,"server":self.client.server,"pending":self.pending})
    def tick(self):
        now=self.clock();cache=local_cache(self.home)
        pending=self.pending
        payload={"instance":self.instance,"cache":cache}
        if pending:
            # Preserve first observed cached intent throughout the outage; the
            # current cache is separately sent on successful heartbeat.
            payload["outage"]={"event_id":pending["event_id"],"duration":min(31536000,max(0,now-pending["started"])),
                               "attempts":pending["attempts"],"reason":pending["reason"],"cache":pending["cache"]}
        try:
            r=self.client.post("/a08/v1/heartbeat",payload)
            if r.get("status")!="authenticated":raise RuntimeError("Heartbeat was not accepted")
        except Exception as e:
            if not pending:pending={"event_id":str(uuid.uuid4()),"started":now,"attempts":0,"reason":safe(e),"cache":cache}
            pending["attempts"]=min(10000000,pending["attempts"]+1);self.pending=pending
            try:self._save()
            except OSError as err:self.log("Offline journal write failed: "+safe(err))
            self.log("OFFLINE / heartbeat not accepted; existing module caches remain under their independent agents.")
            return False
        if pending:
            self.pending=None
            try:self._save()
            except OSError as e:self.log("Recovery acknowledgement saved only in memory; duplicate retry is deduplicated: "+safe(e))
            self.log("RECONNECTED | Authenticated; recovery journal delivered. "+str(r.get("sync")))
        else:self.log("AUTHENTICATED | "+str(r.get("sync")))
        return True
    def run(self):
        while True:
            self.tick()
            time.sleep(3.5+random.random())

def main():
    p=argparse.ArgumentParser(description=__doc__)
    home=Path.home()/"aegis-pki"
    p.add_argument("--server",default="https://192.168.112.1:8000");p.add_argument("--device",default="LAB-PC-WIN-001")
    p.add_argument("--pki",type=Path,default=home/"windows-student")
    p.add_argument("--connect-ip",help="Explicit teacher transport IP; TLS still verifies --server identity.")
    p.add_argument("--data",type=Path,default=home/"a08-client")
    a=p.parse_args()
    with local_lock(a.data):
        h=Heartbeat(Client(a.server,a.pki,a.device,a.connect_ip),a.data,home)
        try:h.run()
        except KeyboardInterrupt:h.log("Heartbeat stopped; no module policy was released.")
if __name__=="__main__":main()
