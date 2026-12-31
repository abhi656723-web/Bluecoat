"""Durable Bluetooth radio changes. Release only after authenticated END."""
import json
from pathlib import Path
from aegis_usb_v2.lifecycle import atomic_json
from .windows import Radio

class RadioSession:
    def __init__(self,folder,radio=None):
        self.path=Path(folder)/"radio_session.json"
        self.path.parent.mkdir(parents=True,exist_ok=True)
        self.radio=radio or Radio()
        self.state=json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else None

    def save(self):
        atomic_json(self.path,self.state)

    def active(self):
        return bool(self.state and self.state["phase"]=="active")

    def begin(self,cmd):
        s=self.state
        if s and s["phase"]!="released":
            if cmd["exam_id"]!=s["exam_id"] or cmd["exam_revision"]!=s["exam_revision"] or s["phase"]!="active":
                raise RuntimeError("Previous Bluetooth session must be restored first.")
            return
        if s and cmd["exam_revision"]<=s["exam_revision"]:
            raise RuntimeError("Stale Bluetooth exam command.")
        self.state={"phase":"active","exam_id":cmd["exam_id"],"exam_revision":cmd["exam_revision"],
                    "last_bt_revision":-1,"suspended":-1,"original":{}}
        self.save()

    def _remember(self,id,d):
        if id not in self.state["original"]:
            if d["code"] not in (0,22): raise RuntimeError("Unknown original radio state")
            self.state["original"][id]={"enabled":d["code"]==0,"name":d.get("name") or id}
            self.save()

    def block(self):
        if not self.active(): raise RuntimeError("No active Bluetooth session")
        devices=self.radio.discover()
        errors=[]
        for id,d in devices.items():
            if not self.radio.supported(d):
                errors.append("Unsupported radio: "+str(d.get("name")))
                continue
            try:
                self._remember(id,d)
                if d["code"]!=22: self.radio.change(id,False)
            except Exception as e: errors.append(str(e))
        after=self.radio.discover()
        if any(not self.radio.supported(d) or d["code"]!=22 for d in after.values()):
            errors.append("Not all present radios verified disabled")
        if any(id not in self.state["original"] for id in after):
            errors.append("New radio appeared during readback")
        if errors: raise RuntimeError("; ".join(errors))
        return after

    def enable(self):
        if not self.active(): raise RuntimeError("No active Bluetooth session")
        devices=self.radio.discover()
        if not devices: raise RuntimeError("No present Bluetooth radio")
        if any(not self.radio.supported(d) or d["code"] not in (0,22) for d in devices.values()):
            raise RuntimeError("Unsupported or unhealthy Bluetooth radio")
        for id,d in devices.items():
            self._remember(id,d)
            if d["code"]==22: self.radio.change(id,True)
        after=self.radio.discover()
        if set(after)!=set(devices) or any(d["code"]!=0 for d in after.values()):
            raise RuntimeError("Radio enable readback mismatch")
        return after

    def suspend(self,rev):
        if self.active():
            self.state["suspended"]=max(self.state["suspended"],rev)
            self.save()

    def release(self,cmd):
        s=self.state
        if s and s["phase"]!="released":
            if s["exam_id"]!=cmd["exam_id"]:
                raise RuntimeError("Release is for a different session.")
            if s["phase"]=="active" and cmd["exam_revision"]<=s["exam_revision"]:
                raise RuntimeError("Stale Bluetooth release.")
            if s["phase"]=="releasing" and cmd["exam_revision"]!=s["exam_revision"]:
                raise RuntimeError("Release revision mismatch.")
            s["exam_revision"]=cmd["exam_revision"];s["phase"]="releasing";self.save()
            current=self.radio.discover()
            for id,original in s["original"].items():
                if id not in current: raise RuntimeError("Reconnect missing radio: "+original["name"])
                if not self.radio.supported(current[id]): raise RuntimeError("Radio no longer supported.")
                desired=0 if original["enabled"] else 22
                if current[id]["code"]!=desired: self.radio.change(id,original["enabled"])
            again=self.radio.discover()
            for id,original in s["original"].items():
                if id not in again or again[id]["code"]!=(0 if original["enabled"] else 22):
                    raise RuntimeError("Restoration readback mismatch.")
        elif s and cmd["exam_revision"]<s["exam_revision"]:
            raise RuntimeError("Stale release.")
        if not s or s["phase"]!="released" or s["exam_id"]!=cmd["exam_id"]:
            self.state={"phase":"released","exam_id":cmd["exam_id"],"exam_revision":cmd["exam_revision"],"original":{}}
            self.save()
