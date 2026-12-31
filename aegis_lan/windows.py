"""Native NetSecurity control, scoped to a durable per-installation group."""
import base64
import json
import os
import subprocess
import uuid
from collections import Counter
from pathlib import Path
from .policy import merge,interval,digest
from .store import clean

HERE=Path(__file__).resolve().parent

def powershell(owner,op,**params):
    if os.name!="nt":raise RuntimeError("Native Windows required")
    script=(HERE/"firewall.ps1").read_text(encoding="utf-8")
    encoded=base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    req=json.dumps(dict(owner=owner,op=op,**params),ensure_ascii=True)
    p=subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-EncodedCommand",encoded],
                     env={**os.environ,"AEGIS_LAN_REQUEST":req},capture_output=True,
                     encoding="utf-8-sig",errors="replace",timeout=55,creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
    if p.returncode:
        raise RuntimeError(clean(p.stderr or p.stdout or "NetSecurity failed",480))
    try:return json.loads(p.stdout)
    except ValueError as e:raise RuntimeError("Invalid NetSecurity response: "+clean(p.stdout or p.stderr,250)) from e

def _text(v):return str(v or "").strip().casefold()
def _any(values):return isinstance(values,list) and len(values)==1 and _text(values[0])=="any"

def healthy(snapshot):
    p=snapshot.get("profiles",[]);s=snapshot.get("services",[])
    if {x.get("name") for x in p}!={"Domain","Private","Public"} or any(_text(x.get("enabled"))!="true" or _text(x.get("local_rules"))=="false" for x in p):
        raise RuntimeError("Every effective firewall profile must be enabled and accept local rules. No profile setting was changed.")
    if {x.get("name") for x in s}!={"BFE","MpsSvc"} or any(_text(x.get("status"))!="running" for x in s):
        raise RuntimeError("Firewall engine/service is unavailable.")

def specs(deny):
    return [{"direction":d,"remote":deny[i:i+40]} for d in ("Inbound","Outbound") for i in range(0,len(deny),40)]

def shape(row):
    return (_text(row["direction"]),tuple(merge(interval(x) for x in row["remote"])))

def safe_rule(row,owner):
    try:
        profile=_text(row["profile"])
        if profile!="any" and set(x.strip() for x in profile.split(","))!={"domain","private","public"}:return False
        return (row["group"]==owner and _text(row["enabled"])=="true" and _text(row["action"])=="block"
                and _text(row["direction"]) in ("inbound","outbound") and _any(row["local"])
                and _text(row["protocol"]) in ("any","256") and _any(row["local_port"]) and _any(row["remote_port"])
                and _text(row["program"])=="any" and _text(row["package"]) in ("","any")
                and _text(row["service"])=="any" and _any(row["iface"]) and _text(row["iface_type"])=="any")
    except (KeyError,TypeError):return False

def matches(rows,wanted,owner):
    try:return len(rows)==len(wanted) and all(safe_rule(r,owner) for r in rows) and Counter(map(shape,rows))==Counter(map(shape,wanted))
    except (KeyError,ValueError,TypeError):return False

class Firewall:
    def __init__(self,owner,runner=powershell):
        self.owner,self.runner=owner,runner
    def call(self,op,**kwargs):return self.runner(self.owner,op,**kwargs)
    def probe(self):return self.call("probe")
    def inspect(self):return self.call("inspect")
    def remove(self,snap):
        names=list(dict.fromkeys(r["name"] for r in snap["persistent"]))
        if names:self.call("remove",names=names)
        after=self.inspect()
        if after["persistent"] or after["active"]:raise RuntimeError("AEGIS firewall rules remain after release.")
        return after
    def sync(self,deny):
        before=self.inspect()
        if not deny:
            after=self.remove(before) if before["persistent"] or before["active"] else before
            return after,False
        healthy(before)
        wanted=specs(deny)
        if matches(before["persistent"],wanted,self.owner) and matches(before["active"],wanted,self.owner):
            return before,False
        # Make new generation while the old deny rules remain. On failure, only clean
        # the new generation; retain existing rules rather than silently releasing.
        gen=uuid.uuid4().hex[:12]
        new=[{**r,"name":f"{self.owner}-{gen}-{i}"} for i,r in enumerate(wanted)]
        names={r["name"] for r in new}
        try:
            self.call("create",rules=new)
            mid=self.inspect();healthy(mid)
            if not all(matches([r for r in mid[k] if r["name"] in names],wanted,self.owner) for k in ("active","persistent")):
                raise RuntimeError("New rules failed effective or persistent readback.")
        except Exception:
            try:self.call("remove",names=list(names))
            except Exception:pass
            raise
        old=[r["name"] for r in mid["persistent"] if r["name"] not in names]
        if old:self.call("remove",names=old)
        after=self.inspect();healthy(after)
        if not all(matches(after[k],wanted,self.owner) for k in ("active","persistent")):
            raise RuntimeError("Final firewall readback mismatch. Restrictions may be incomplete.")
        return after,True
