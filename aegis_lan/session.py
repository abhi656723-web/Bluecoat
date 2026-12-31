"""Durable policy cache and exclusive local agent lock."""
import json
import os
from pathlib import Path
import uuid
from contextlib import contextmanager
from aegis_usb_v2.lifecycle import atomic_json
from .policy import MODES,trusted_hosts
from aegis_usb_v2.protocol import exam_id

@contextmanager
def local_lock(folder):
    folder.mkdir(parents=True,exist_ok=True)
    f=(folder/"agent.lock").open("a+b")
    locked=False
    try:
        f.seek(0)
        if os.name=="nt":
            import msvcrt
            try:msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
            except OSError as e:raise RuntimeError("Another LAN agent or recovery operation is running.") from e
        else:
            import fcntl
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        locked=True
        yield
    finally:
        if locked:
            f.seek(0)
            if os.name=="nt":msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)
            else:fcntl.flock(f,fcntl.LOCK_UN)
        f.close()

def validate(cmd):
    state=cmd.get("state");mode=cmd.get("mode")
    if state not in ("IDLE","ACTIVE","ENDED") or mode not in MODES:raise ValueError("Invalid LAN command")
    for k in ("exam_revision","lan_revision"):
        if type(cmd.get(k)) is not int or cmd[k]<0:raise ValueError("Invalid revision")
    if state!="IDLE":exam_id(cmd.get("exam_id"))
    elif cmd.get("exam_id") is not None or cmd["exam_revision"]!=0:raise ValueError("Invalid idle command")
    if state!="ACTIVE" and mode!="MONITOR":raise ValueError("Invalid release mode")
    trusted=trusted_hosts(cmd.get("trusted"))
    if mode in ("MONITOR","CLOSED_BOOK") and trusted:raise ValueError("Unexpected trusted hosts")
    return {**{k:cmd[k] for k in ("state","exam_id","exam_revision","lan_revision","mode")},"trusted":trusted}

class Session:
    def __init__(self,folder,teacher,device):
        self.folder=Path(folder);self.folder.mkdir(parents=True,exist_ok=True)
        self.path=self.folder/"session.json";marker=self.folder/"owner.json"
        if marker.exists():
            ident=json.loads(marker.read_text(encoding="utf-8"))
            if ident.get("device")!=device:raise RuntimeError("LAN data belongs to another enrolled PC.")
        else:
            ident={"owner":"AEGIS-LAN-v1-"+uuid.uuid4().hex,"device":device}
            atomic_json(marker,ident)
        self.owner=ident["owner"];self.teacher=teacher;self.device=device
        self.state=json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else None
        if self.state and self.state["phase"]!="released" and self.state["teacher"]!=teacher:
            raise RuntimeError("Saved active LAN policy is bound to another teacher IP. Restore it first.")
    def save(self,obj):
        atomic_json(self.path,obj);self.state=obj
    def active(self):return bool(self.state and self.state["phase"]=="active")
    def command(self,cmd):
        cmd=validate(cmd);s=self.state
        if cmd["state"]=="IDLE":
            if s and s["phase"]!="released":raise RuntimeError("Server idle with saved restrictions. Retained.")
            return cmd
        if s:
            old=s["command"]
            if cmd["exam_revision"]<old["exam_revision"]:raise RuntimeError("Stale exam revision")
            if s["phase"]!="released" and cmd["exam_id"]!=old["exam_id"]:raise RuntimeError("Previous LAN session needs release")
            if cmd["exam_id"]!=old["exam_id"] and cmd["exam_revision"]<=old["exam_revision"]:raise RuntimeError("New revision must increase")
            if cmd["state"]=="ACTIVE" and cmd["exam_id"]==old["exam_id"]:
                if s["phase"]!="active" or cmd["exam_revision"]!=old["exam_revision"]:raise RuntimeError("Not an active saved exam. End and release it first.")
                if cmd["lan_revision"]<old["lan_revision"] or (cmd["lan_revision"]==old["lan_revision"] and cmd!=old):raise RuntimeError("Stale/inconsistent LAN revision")
            if cmd["state"]=="ENDED" and cmd["exam_id"]==old["exam_id"] and old["state"]=="ACTIVE" and cmd["exam_revision"]<=old["exam_revision"]:
                raise RuntimeError("Release revision must increase.")
        phase="active" if cmd["state"]=="ACTIVE" else "releasing"
        if s and s["phase"]=="released" and s["command"]==cmd:return cmd
        new={"phase":phase,"command":cmd,"teacher":self.teacher,"device":self.device}
        if s!=new:self.save(new)
        return cmd
    def released(self,cmd):
        self.save({"phase":"released","command":cmd,"teacher":self.teacher,"device":self.device})
