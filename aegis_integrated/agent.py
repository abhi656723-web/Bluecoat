"""Integrated Windows agent. Uses existing USB mTLS client, separate Bluetooth state."""
import argparse
import ctypes
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import time

from aegis_usb_v2.agent import Client
from .radio_session import RadioSession
from .store import ACCESS, clean
from .windows import local_inventory, bluetooth_inventory

def supervision_violation(mode,info,local,params):
    if not local.get("local_ok"):
        return "LAN/USB/transfer monitoring unavailable"
    if local.get("fsquirt"):
        return "Windows Bluetooth file-transfer utility observed; radio access revoked."
    if any(x.get("bluetooth_pan") and str(x.get("status")).casefold()=="up" for x in local.get("network",[])):
        return "Active Bluetooth PAN adapter observed; radio access revoked."
    if not info.get("bt_ok"):
        return "Bluetooth connection monitoring unavailable"
    if mode in ("TEST","SUPERVISED"):
        address=params.get("address")
        if not address: return "Selected Bluetooth identity missing"
        connected=set(info.get("connected",[]))
        paired=set(info.get("paired",[]))
        if connected-{address}:
            return "Unexpected connected Bluetooth endpoint detected"
        if paired-set(params.get("baseline",[])):
            return "New paired Bluetooth endpoint detected after selection"
        if mode=="TEST" and address not in connected:
            return "Selected Bluetooth endpoint is not connected"
    return ""

class Agent:
    def __init__(self,args):
        self.args=args
        self.folder=args.data
        self.folder.mkdir(parents=True,exist_ok=True)
        self.client=Client(args.server,args.pki,args.device,getattr(args,"connect_ip",None))
        self.radio=RadioSession(self.folder)
        self.inv={"local_ok":False,"bt_ok":False,"network":[],"usb":[],"peripherals":[],"connected":[],"paired":[]}
        self.local_at=0.0;self.access_key=None;self.deadline=0.;self.access_radios=None
        self.connected_once=False;self.reconnect_deadline=0.
        self.proc=None;self.result_path=None;self.request=None;self.pending=None
        self.last_log=None;self.last_report_key=None;self.last_report_at=0.0
        self.was_connected=False
        if self.radio.active():
            try:
                self.radio.suspend(self.radio.state.get("last_bt_revision",-1))
                self.radio.block()
            except Exception as e:
                # Retry via normal agent loop, do not silently stop recovering.
                self.log("Startup Bluetooth lockdown failed; retrying: "+clean(e))

    def log(self,msg):
        if msg!=self.last_log: print(msg,flush=True);self.last_log=msg

    def local(self,force=False):
        if force or time.monotonic()-self.local_at>=10:
            try:self.inv.update(local_inventory());self.local_at=time.monotonic()
            except Exception as e:
                self.inv.update(local_ok=False,network=[],usb=[],fsquirt=False,local_error=clean(e))
        return self.inv

    def clear_bt(self):
        self.inv.update(bt_ok=False,peripherals=[],connected=[],paired=[],bt_error="")
        self.access_key=None;self.access_radios=None;self.deadline=0;self.connected_once=False

    def cancel_process(self):
        if self.proc:
            if self.proc.poll() is None:
                # Only the process tree created by this agent for a requested challenge.
                try:
                    subprocess.run(["taskkill.exe","/PID",str(self.proc.pid),"/T","/F"],
                                   capture_output=True,timeout=5,
                                   creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
                except Exception:
                    try:self.proc.terminate()
                    except OSError:pass
            try:self.proc.wait(timeout=2)
            except Exception:pass
            self.proc=None
        if self.result_path:
            try:self.result_path.unlink(missing_ok=True)
            except OSError:pass
        self.result_path=None;self.request=None

    def report(self,cmd,phase,detail):
        detail=clean(detail)
        self.log(phase+" | "+detail)
        data={k:cmd[k] for k in ("exam_id","exam_revision","bt_revision")}
        data.update(phase=phase,detail=detail,inventory=self.inv)
        # Report on any state or inventory change and at least every 12 seconds.
        encoded=json.dumps(data,sort_keys=True)
        if encoded==self.last_report_key and time.monotonic()-self.last_report_at<12:return
        val=self.client.post("/integrated/v1/report",data)
        if val.get("status") in ("recorded","stale"):
            self.last_report_key=encoded;self.last_report_at=time.monotonic()

    def pending_result(self,cmd,status,why):
        p=cmd["params"]
        self.pending={"exam_id":cmd["exam_id"],"bt_revision":cmd["bt_revision"],
                      "request_id":p["request_id"],"status":status,"detail":clean(why)}
        self.cancel_process()
        self.radio.suspend(cmd["bt_revision"])
        try:self.radio.block()
        except Exception as e:
            self.pending.update(status="FAIL",detail=clean("Radio re-lock failed: "+str(e)))
        self.clear_bt()
        self.deliver_pending(cmd)

    def deliver_pending(self,cmd):
        if not self.pending:return
        result=self.client.post("/integrated/v1/result",self.pending)
        if result.get("status") in ("recorded","duplicate","stale"):
            self.log("CHALLENGE "+self.pending["status"]+" | "+str(result.get("status")))
            self.pending=None

    def fail_closed(self,cmd,why):
        self.cancel_process()
        self.radio.suspend(cmd["bt_revision"])
        try:
            actual=self.radio.block()
            self.clear_bt()
            self.report(cmd,"SUSPENDED" if actual else "NO_ADAPTER",why)
        except Exception as e:
            self.clear_bt()
            self.report(cmd,"ERROR",str(why)+"; lockdown error: "+str(e))

    def open_access(self,cmd):
        mode,p,rev=cmd["mode"],cmd["params"],cmd["bt_revision"]
        key=(cmd["exam_id"],rev,mode)
        if self.radio.state["suspended"]>=rev:
            self.cancel_process();self.radio.block();self.clear_bt()
            self.report(cmd,"SUSPENDED","Permission was revoked locally. Teacher must issue a new command.")
            return
        expiry=cmd.get("expires")
        if not isinstance(expiry,(float,int)) or not math.isfinite(expiry):
            self.fail_closed(cmd,"Invalid permission deadline.")
            return
        remaining=min(300,expiry-time.time())
        if remaining<=0:
            self.fail_closed(cmd,"Temporary permission expired.")
            return
        if self.access_key!=key:
            if self.request and self.request!=p.get("request_id"):self.cancel_process()
            self.access_key=key;self.deadline=time.monotonic()+remaining
            self.access_radios=None;self.connected_once=False
            self.reconnect_deadline=time.monotonic()+20
        else:self.deadline=min(self.deadline,time.monotonic()+remaining)
        if time.monotonic()>=self.deadline:
            self.fail_closed(cmd,"Local permission deadline reached.");return
        # Snapshot/verify radio and never enable a new radio during an exception.
        current=self.radio.radio.discover()
        if self.access_radios is not None and set(current)!=self.access_radios:
            self.fail_closed(cmd,"Bluetooth adapter inventory changed.");return
        if self.access_radios is None:
            current=self.radio.enable();self.access_radios=set(current)
        elif any(d.get("code")!=0 or not self.radio.radio.supported(d) for d in current.values()):
            self.fail_closed(cmd,"Bluetooth radio state changed unexpectedly.");return
        local=self.local(force=True)
        try:
            self.inv.update(bluetooth_inventory());self.inv["bt_error"]=""
        except Exception as e:
            self.inv.update(bt_ok=False,bt_error=clean(e),peripherals=[],paired=[],connected=[])
        violation=supervision_violation(mode,self.inv,local,p)
        if time.monotonic()>=self.deadline:violation="Permission expired during monitoring."
        if mode=="SUPERVISED" and not violation:
            if p["address"] in self.inv.get("connected",[]):self.connected_once=True
            elif self.connected_once or time.monotonic()>=self.reconnect_deadline:
                violation="Approved endpoint disconnected or did not reconnect in time."
        if violation:
            if mode=="TEST":self.pending_result(cmd,"FAIL",violation);return
            self.fail_closed(cmd,violation);return
        if mode=="TEST":
            if self.request is None:
                self.request=p["request_id"]
                self.result_path=self.folder/("challenge-"+self.request+".json")
                self.result_path.unlink(missing_ok=True)
                self.proc=subprocess.Popen([sys.executable,"-m","aegis_integrated.challenge",
                                             "--kind",p["kind"],"--expected-pnp",p["target"],
                                             "--container",p.get("container",""),
                                             "--output",str(self.result_path)])
            if self.result_path and self.result_path.exists():
                try:
                    obj=json.loads(self.result_path.read_text(encoding="utf-8"))
                    status="PASS" if obj.get("status")=="PASS" else "FAIL"
                    detail=clean(obj.get("detail","No challenge details"))
                except Exception as e:status="FAIL";detail=clean(e)
                # Connection, pairing, transfer/PAN and expiry were checked above;
                # the UI separately checked source/endpoint identity.
                self.pending_result(cmd,status,detail)
                return
            if self.proc and self.proc.poll() is not None:
                self.pending_result(cmd,"FAIL","Challenge process exited without a result.");return
        phases={"WINDOW":"WINDOW_ENABLED","TEST":"TEST_RUNNING","SUPERVISED":"SUPERVISED_ENABLED","OPEN":"OPEN_ENABLED"}
        detail={"WINDOW":"General temporary pairing access; monitor indicators only.",
                "TEST":"Student verification UI requested; unrelated input does not count.",
                "SUPERVISED":"Selected endpoint monitored. Profile-level isolation is NOT verified.",
                "OPEN":"General temporary Bluetooth access; not a secure exception."}[mode]
        self.report(cmd,phases[mode],detail)

    def step(self,cmd):
        st=cmd.get("state")
        if st=="IDLE":
            if self.radio.state and self.radio.state["phase"]!="released":raise RuntimeError("Server is idle; unreleased local Bluetooth state retained.")
            self.clear_bt();self.local();self.report(cmd,"IDLE","No active exam; no Bluetooth changes.")
            return
        if st=="ENDED":
            self.cancel_process();self.radio.release(cmd)
            self.clear_bt();self.local();self.report(cmd,"RELEASED","Original saved radio configuration restored or no change required.")
            return
        if st!="ACTIVE":raise RuntimeError("Invalid exam state.")
        self.radio.begin(cmd)
        rev=cmd.get("bt_revision")
        if type(rev) is not int or rev<0 or rev<self.radio.state["last_bt_revision"]:
            raise RuntimeError("Stale Bluetooth permission revision.")
        if rev!=self.radio.state["last_bt_revision"]:
            self.radio.state["last_bt_revision"]=rev;self.radio.save()
        if self.pending:
            self.deliver_pending(cmd)
            # The result handler may have changed the requested policy.
            self.radio.block();self.clear_bt();return
        if cmd["mode"]=="BLOCKED":
            self.cancel_process();self.clear_bt()
            actual=self.radio.block();self.local()
            self.report(cmd,"BLOCKED" if actual else "NO_ADAPTER",
                        "Present supported radio PnP readback: disabled." if actual else "No supported present radio detected.")
        elif cmd["mode"] in ACCESS:self.open_access(cmd)
        else:raise RuntimeError("Unknown Bluetooth access mode")

    def run(self):
        self.log("AEGIS integrated Bluetooth / inventory agent: "+self.args.device)
        try:
            while True:
                cmd=None
                try:
                    cmd=self.client.post("/integrated/v1/policy",{})
                    if not self.was_connected:self.last_report_key=None
                    self.was_connected=True
                    self.step(cmd)
                except Exception as e:
                    self.was_connected=False
                    self.log("Agent error / connection unavailable: "+str(e))
                    self.cancel_process()
                    if self.radio.active():
                        try:
                            self.radio.suspend(self.radio.state["last_bt_revision"]);self.radio.block()
                        except Exception as err:self.log("LOCAL RADIO LOCKDOWN FAILED: "+str(err))
                    self.clear_bt()
                    if cmd:
                        try:self.report(cmd,"ERROR",clean(e))
                        except Exception:pass
                time.sleep(2)
        except KeyboardInterrupt:
            self.log("Agent stopping. Active Bluetooth exceptions are revoked locally.")
        finally:
            self.cancel_process()
            if self.radio.active():
                try:self.radio.suspend(self.radio.state["last_bt_revision"]);self.radio.block()
                except Exception as err:self.log("FINAL LOCKDOWN FAILED: "+str(err))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--server",default="https://192.168.112.1:8000")
    p.add_argument("--device",default="LAB-PC-WIN-001")
    p.add_argument("--pki",type=Path,default=Path.home()/"aegis-pki"/"windows-student")
    p.add_argument("--connect-ip",help="Explicit teacher transport IP; TLS still verifies --server identity.")
    p.add_argument("--data",type=Path,default=Path.home()/"aegis-pki"/"integrated-client")
    args=p.parse_args()
    if os.name!="nt" or not ctypes.windll.shell32.IsUserAnAdmin():
        raise SystemExit("Run on native Windows in administrator Git Bash.")
    if (Path.home()/"aegis-pki"/"bluetooth-v1"/"adapter_backup.json").exists():
        raise SystemExit("Old Bluetooth backup pending. Restore with the old agent before this upgrade.")
    Agent(args).run()

if __name__=="__main__":main()
