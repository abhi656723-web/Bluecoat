"""Windows LAN agent: authenticated policy, persistent rules, independent of Bluetooth."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import random
import time
from ipaddress import ip_network,ip_address
from .policy import plan,allowed_by_plan,teacher_host,digest
from .session import Session,local_lock
from .windows import Firewall,healthy
from .store import clean
from aegis_usb_v2.agent import Client
from aegis_usb_v2.transport import route_ip

def local_networks(raw):
    nets=set(raw["routes"])
    for entry in raw["addresses"]:
        addr=entry["address"].split("%")[0]
        n=ip_network(f"{addr}/{entry['prefix']}",strict=False)
        if n.prefixlen>0:nets.add(str(n))
    return sorted(nets)

def summarize(raw,deny,teacher):
    ad=sorted(raw["adapters"],key=lambda x:(x["index"],x["name"]))
    addresses=sorted(raw["addresses"],key=lambda x:(x["index"],x["address"],x["prefix"]))
    nets=local_networks(raw)
    own=set()
    for addr in addresses:
        try:own.add(str(ip_address(addr["address"].split("%")[0])))
        except ValueError:pass
    review=[];count=0;service=[];service_count=0
    for t in raw.get("tcp",[]):
        try:
            ip=ip_address(t["remote"].split("%")[0])
            if getattr(ip,"ipv4_mapped",None):ip=ip.ipv4_mapped
        except ValueError:continue
        if ip.is_loopback or str(ip) in own or str(ip)==teacher:continue
        if not allowed_by_plan(str(ip),deny):
            count+=1
            if len(review)<40:review.append(t)
        if any(p in (21,22,139,445,3389,5900) for p in (t["remote_port"],t["local_port"])):
            service_count+=1
            if len(service)<20:service.append(t)
    return {"network_ok":True,"adapters":ad[:50],"addresses":addresses[:100],"local_networks":nets[:100],"dns":raw.get("dns",[])[:20],
            "network_key":digest([ad,addresses,nets]),"network_truncated":len(ad)>50 or len(addresses)>100 or len(nets)>100,
            "tcp_ok":bool(raw.get("tcp_ok")),"tcp_complete":bool(raw.get("tcp_complete")),
            "tcp_denied_count":count,"tcp_review":review,"service_count":service_count,"service_review":service,
            "teacher":teacher}

class Agent:
    def __init__(self,client,session,firewall):
        self.client,self.session,self.firewall=client,session,firewall
        self.last=None;self.last_at=0.;self.last_log=None
        self.last_key=None;self.last_eval=0.;self.last_result=None;self.was_online=False

    def log(self,msg):
        if msg!=self.last_log:
            print("LAN | "+msg,flush=True);self.last_log=msg

    def report(self,cmd,phase,detail,inv):
        detail=clean(detail)
        self.log(phase+" | "+detail)
        obj={k:cmd[k] for k in ("exam_id","exam_revision","lan_revision")}
        obj.update(phase=phase,detail=detail,inventory=inv)
        fingerprint=digest(obj)
        if fingerprint!=self.last or time.monotonic()-self.last_at>=15:
            out=self.client.post("/lan/v1/report",obj)
            if out.get("status") not in ("recorded","stale"):raise RuntimeError("Unexpected report response")
            self.last=fingerprint;self.last_at=time.monotonic()

    def evaluate(self,cmd):
        phase="IDLE" if cmd["state"]=="IDLE" else "RELEASED" if cmd["state"]=="ENDED" else "MONITORING" if cmd["mode"]=="MONITOR" else "CONFIGURED"
        inv={"network_ok":False,"teacher":self.session.teacher,"planned_ranges":[],"tcp_ok":False}
        raw=None;probe_error=None
        if phase=="RELEASED":
            try:
                after,changed=self.firewall.sync([])
                self.session.released(cmd)
                inv.update(rule_count=0,profiles=after["profiles"])
                try:healthy(after);inv["firewall_ready"]=True
                except Exception as e:inv.update(firewall_ready=False,firewall_error=clean(e))
            except Exception as e:return "ERROR","LAN release incomplete: "+clean(e),inv
        try:
            raw=self.firewall.probe()
            inv.update(summarize(raw,[],self.session.teacher))
        except Exception as e:probe_error=clean(e)
        if phase=="RELEASED":
            return phase,"AEGIS-owned LAN rules removed; original firewall rules and profile settings left unchanged."+((" Network inventory unavailable: "+probe_error) if probe_error else ""),inv
        try:
            if phase=="IDLE":
                snap=self.firewall.inspect()
                if snap["persistent"] or snap["active"]:raise RuntimeError("Orphan AEGIS rules found while server IDLE; administrator recovery required.")
                inv.update(rule_count=0,profiles=snap["profiles"])
                try:healthy(snap);inv["firewall_ready"]=True
                except Exception as e:inv.update(firewall_ready=False,firewall_error=clean(e))
                return phase,"No active exam; no AEGIS network restrictions."+((" Network inventory unavailable: "+probe_error) if probe_error else ""),inv
            # Closed/restricted plans do not depend on the local route inventory.
            if cmd["mode"]=="OPEN_INTERNET" and raw is None:raise RuntimeError("Cannot calculate current local peers: "+str(probe_error))
            deny=plan(cmd["mode"],self.session.teacher,cmd["trusted"],local_networks(raw) if raw else [])
            inv["planned_ranges"]=deny
            if raw:inv.update(summarize(raw,deny,self.session.teacher))
            snap,changed=self.firewall.sync(deny)
            inv.update(rule_count=len(snap["active"]),profiles=snap["profiles"],drift_repaired=changed)
            try:healthy(snap);inv["firewall_ready"]=True
            except Exception as e:inv.update(firewall_ready=False,firewall_error=clean(e))
            if phase=="CONFIGURED":
                detail="AEGIS deny rules verified in effective and persistent firewall stores. Real traffic test required."
                if probe_error:return "ERROR",detail+" Network inventory unavailable: "+probe_error,inv
                return phase,detail,inv
            return phase,"Monitoring only; AEGIS network rules removed. Network traffic is not restricted by this module.",inv
        except Exception as e:return "ERROR",clean(e),inv

    def run(self):
        self.log("Network agent started. Teacher IP "+self.session.teacher)
        try:
            while True:
                cmd=None;online=False
                try:
                    raw=self.client.post("/lan/v1/policy",{})
                    cmd=self.session.command(raw);online=True
                    if not self.was_online:self.last_key=None;self.last=None
                except Exception as e:
                    self.log("Policy unavailable / rejected: "+clean(e))
                    if self.session.active():cmd=self.session.state["command"]
                if cmd is not None:
                    key=digest(cmd)
                    # Re-read firewall state periodically and immediately for changed commands.
                    if key!=self.last_key or time.monotonic()-self.last_eval>=10:
                        self.last_result=self.evaluate(cmd)
                        self.last_key=key;self.last_eval=time.monotonic()
                    if self.last_result:
                        phase,detail,inv=self.last_result
                        if online:
                            try:self.report(cmd,phase,detail,inv)
                            except Exception as e:self.log("Report unavailable: "+clean(e))
                        else:self.log("Offline; retained cached policy | "+phase+" | "+detail)
                self.was_online=online
                time.sleep(2.5+random.random())
        except KeyboardInterrupt:
            self.log("Stopped. Owned rules remain until authenticated release.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--server",default="https://192.168.112.1:8000");p.add_argument("--device",default="LAB-PC-WIN-001")
    p.add_argument("--pki",type=Path,default=Path.home()/"aegis-pki"/"windows-student")
    p.add_argument("--connect-ip",help="Explicit teacher transport IP; TLS still verifies --server identity.")
    p.add_argument("--data",type=Path,default=Path.home()/"aegis-pki"/"lan-v1-client")
    a=p.parse_args()
    if os.name!="nt" or not ctypes.windll.shell32.IsUserAnAdmin():p.error("Run on native Windows as administrator.")
    teacher=route_ip(a.connect_ip) if a.connect_ip is not None else teacher_host(a.server)
    with local_lock(a.data):
        session=Session(a.data,teacher,a.device)
        Agent(Client(a.server,a.pki,a.device,a.connect_ip),session,Firewall(session.owner)).run()
if __name__=="__main__":main()
