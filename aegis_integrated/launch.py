"""Start the processes needed for each AEGIS role; stable local testing by default."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from aegis_usb_v2.transport import LEGACY_IDENTITY, LOCAL_ROUTE, route_ip, server_parts, server_url
from aegis_lan.policy import teacher_host

def teacher_bind(host):
    return host if host is not None else LOCAL_ROUTE

def resolve_student(host,server,connect_ip,port):
    if not 1<=port<=65535:raise ValueError("Invalid server port.")
    default_local=host is None and server is None and connect_ip is None
    # Explicit --host or --server retains traditional direct routing unless
    # the lab administrator also supplies a distinct --connect-ip.
    if server is None:
        server=server_url(host if host is not None else LEGACY_IDENTITY,port)
    server_parts(server)
    actual=LOCAL_ROUTE if default_local else route_ip(connect_ip) if connect_ip is not None else teacher_host(server)
    return server.rstrip("/"),actual

def check_route(home,actual,device):
    path=home/"lan-v1-client"/"session.json"
    if path.exists():
        state=json.loads(path.read_text(encoding="utf-8"))
        if state.get("device")!=device:raise RuntimeError("Saved LAN state belongs to another device.")
        if state.get("phase")!="released" and state.get("teacher")!=actual:
            raise RuntimeError("A saved examination is bound to a different teacher route. Restore the original route and complete the authorized release before changing it.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("role",choices=("teacher","student"))
    p.add_argument("--host",help="Teacher listener (default 127.0.0.1); legacy student teacher IP.")
    p.add_argument("--server-port",type=int,default=8000)
    p.add_argument("--dashboard-port",type=int,default=8081)
    p.add_argument("--server",help="Certificate-verified HTTPS teacher identity (student).")
    p.add_argument("--connect-ip",help="Actual teacher connection IP (student); does not change TLS identity.")
    p.add_argument("--device",default="LAB-PC-WIN-001")
    p.add_argument("--pki",type=Path)
    args=p.parse_args()
    home=Path.home()/"aegis-pki"
    if not 1<=args.server_port<=65535 or not 1<=args.dashboard_port<=65535:
        p.error("Invalid port.")
    if args.role=="teacher":
        if args.server is not None or args.connect_ip is not None:p.error("--server and --connect-ip apply only to the student.")
        pki=args.pki or home
        bind=teacher_bind(args.host)
        commands=[["aegis_usb_v2.server","--host",bind,"--port",str(args.server_port),"--pki",str(pki)],
                  ["aegis_usb_v2.dashboard","--port",str(args.dashboard_port)]]
        for name in ("server.crt","server.key","ca.crt"):
            if not (pki/name).is_file():p.error("Missing teacher certificate: "+str(pki/name))
        print("Teacher dashboard: http://127.0.0.1:"+str(args.dashboard_port),flush=True)
        print("Teacher listening on "+bind+":"+str(args.server_port)+"; existing certificates unchanged.",flush=True)
    else:
        if os.name!="nt" or not ctypes.windll.shell32.IsUserAnAdmin():
            p.error("Open Git Bash as Administrator on native Windows.")
        if (home/"bluetooth-v1"/"adapter_backup.json").exists():p.error("Restore old Bluetooth backup before starting.")
        pki=args.pki or home/"windows-student"
        for name in ("device.crt","device.key","ca.crt"):
            if not (pki/name).is_file():p.error("Missing student certificate: "+str(pki/name))
        try:
            server,actual=resolve_student(args.host,args.server,args.connect_ip,args.server_port)
            check_route(home,actual,args.device)
        except (ValueError,RuntimeError,OSError,KeyError) as e:p.error(str(e))
        opts=["--server",server,"--connect-ip",actual,"--device",args.device,"--pki",str(pki)]
        print("Teacher certificate identity: "+server,flush=True)
        print("Teacher connection IP: "+actual+" (certificate identity verification stays enabled).",flush=True)
        commands=[["aegis_usb_v2.agent",*opts],["aegis_integrated.agent",*opts],["aegis_lan.agent",*opts],["aegis_reconnect.agent",*opts]]
    children=[]
    try:
        for cmd in commands:
            children.append(subprocess.Popen([sys.executable,"-u","-m",*cmd]))
        print("All role processes launched. End exam and wait for releases before closing this terminal.",flush=True)
        if args.role=="teacher":
            while all(c.poll() is None for c in children):time.sleep(.5)
            print("A teacher process exited; restart both teacher processes.",flush=True)
        else:
            seen=set()
            while any(c.poll() is None for c in children):
                for i,c in enumerate(children):
                    if c.poll() is not None and i not in seen:
                        seen.add(i)
                        print("WARNING: "+commands[i][0]+" stopped. Other agents stay active; restart after authorized release.",flush=True)
                time.sleep(.5)
    except KeyboardInterrupt:
        print("Stopping launcher; an active exam is NOT automatically released.",flush=True)
    finally:
        deadline=time.monotonic()+15
        while any(c.poll() is None for c in children) and time.monotonic()<deadline:
            try:time.sleep(.25)
            except KeyboardInterrupt:break
        for c in children:
            if c.poll() is None:c.terminate()
        for c in children:
            try:c.wait(timeout=5)
            except subprocess.TimeoutExpired:c.kill()
if __name__=="__main__":main()
