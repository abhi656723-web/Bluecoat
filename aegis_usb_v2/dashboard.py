"""Local teacher test dashboard for the AEGIS USB v2 pilot."""
import argparse
import hmac
import json
import secrets
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from .store import Store
from .protocol import validate_policy

MODES = ("closed-book", "restricted-internet", "open-internet")

class Dashboard:
    def __init__(self, data):
        self.data = Path(data)
        self.store = Store(self.data / "usb_v2_server.db")

    def rows(self, name, sql, args=()):
        path = self.data / name
        if not path.exists():
            return []
        db = sqlite3.connect(path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in db.execute(sql, args)]
        finally:
            db.close()

    def profiles(self):
        rows = self.rows("policies.db", """
            SELECT s.id, s.department, s.subject, p.peripheral
            FROM subjects s LEFT JOIN permissions p ON p.subject_id=s.id
            ORDER BY s.department, s.subject, p.peripheral
        """)
        profiles = {}
        for r in rows:
            item = profiles.setdefault(r["id"], {"id":r["id"],"department":r["department"],
                                                 "subject":r["subject"],"permissions":[]})
            if r["peripheral"]:
                item["permissions"].append(r["peripheral"])
        return list(profiles.values())

    def state(self):
        registered = self.rows("devices.db", "SELECT device_id,status FROM devices ORDER BY device_id")
        try:
            stamps = {r["device_id"]:r["last_seen"] for r in self.rows(
                "devices.db","SELECT device_id,last_seen FROM device_presence")}
        except sqlite3.OperationalError as error:
            if "no such table" not in str(error):
                raise
            stamps = {}
        reports = {r["device_id"]:r for r in self.store.status()}
        now = time.time()
        result = []
        for r in registered:
            stamp = stamps.get(r["device_id"])
            age = max(0,int(now-stamp)) if isinstance(stamp,(int,float)) else None
            connection = "REVOKED" if r["status"]!="authorized" else "NEVER CONNECTED" if age is None else "OFFLINE" if age>20 else "ONLINE"
            result.append({**r,"connection":connection,"last_seen_age":age,
                           "exam":reports.get(r["device_id"])})
        return {"devices":result,"profiles":self.profiles(),"sessions":self.store.status(),
                "events":self.store.events(150),"time":now,
                "registry_exists":(self.data/"devices.db").exists(),
                "catalog_exists":(self.data/"policies.db").exists()}

    def start(self, data):
        profile_id = data.get("profile_id")
        mode = data.get("mode")
        devices = data.get("devices")
        if type(profile_id) is not int or mode not in MODES:
            raise ValueError("Select a valid subject and mode.")
        if not isinstance(devices,list) or not devices or len(devices)>200 or any(not isinstance(d,str) for d in devices):
            raise ValueError("Select registered devices.")
        profile = next((p for p in self.profiles() if p["id"]==profile_id),None)
        if not profile:
            raise ValueError("Subject not found in policy database.")
        known = {r["device_id"] for r in self.rows("devices.db","SELECT device_id FROM devices WHERE status='authorized'")}
        if set(devices)-known:
            raise ValueError("A selected device is missing or revoked.")
        policy = validate_policy({"department":profile["department"],"subject":profile["subject"],
                   "exam_mode":mode,"unauthorized_storage":"blocked",
                   "approved_equipment_only":profile["permissions"],
                   "default_external_peripheral_policy":"deny"})
        return {"exam_id":self.store.start(devices,policy)}

    def end(self,data):
        self.store.end(data.get("exam_id"))
        return {"message":"Release requested. Wait for acknowledgements."}

    def authorization(self,data):
        device,status=data.get("device_id"),data.get("status")
        if not isinstance(device,str) or status not in ("authorized","revoked"):
            raise ValueError("Invalid device authorization action.")
        path=self.data/"devices.db"
        if not path.exists():
            raise ValueError("Device registry missing.")
        db=sqlite3.connect(path,timeout=5)
        try:
            with db:
                r=db.execute("UPDATE devices SET status=? WHERE device_id=?",(status,device))
                if not r.rowcount:
                    raise ValueError("Device not found.")
        finally:
            db.close()
        return {"message":f"{device}: {status}."}

def make_handler(dashboard, host, token, html):
    origin="http://"+host
    class Handler(BaseHTTPRequestHandler):
        def reply(self,status,body,content_type):
            self.send_response(status)
            self.send_header("Content-Type",content_type)
            self.send_header("Content-Length",str(len(body)))
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("X-Frame-Options","DENY")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("Content-Security-Policy","default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(body)

        def send_json(self,status,result):
            self.reply(status,json.dumps(result).encode(),"application/json; charset=utf-8")

        def authorized(self, post=False):
            if self.headers.get("Host")!=host:
                self.send_json(403,{"error":"Open the exact local dashboard URL."})
                return False
            if not hmac.compare_digest(self.headers.get("X-Aegis-Token",""),token):
                self.send_json(403,{"error":"Refresh the dashboard to obtain a new session token."})
                return False
            if post and self.headers.get("Origin")!=origin:
                self.send_json(403,{"error":"Cross-origin action refused."})
                return False
            return True

        def do_GET(self):
            if self.headers.get("Host")!=host:
                self.send_json(403,{"error":"Invalid host"})
                return
            if self.path=="/":
                self.reply(200,html,"text/html; charset=utf-8")
                return
            if self.path=="/api/state" and self.authorized():
                try:
                    self.send_json(200,dashboard.state())
                except sqlite3.Error:
                    self.send_json(503,{"error":"Database unavailable. Check local AEGIS databases."})
            elif self.path!="/api/state":
                self.send_json(404,{"error":"Not found"})

        def do_POST(self):
            if not self.authorized(True):
                return
            actions={"/api/start":dashboard.start,"/api/end":dashboard.end,
                     "/api/authorization":dashboard.authorization}
            if self.path not in actions:
                self.send_json(404,{"error":"Not found"})
                return
            try:
                length=int(self.headers.get("Content-Length",0))
                if not 0<length<=20000:
                    raise ValueError("Invalid request length.")
                data=json.loads(self.rfile.read(length))
                if not isinstance(data,dict):
                    raise ValueError("Invalid request.")
                self.send_json(200,actions[self.path](data))
            except (ValueError,TypeError,KeyError) as error:
                self.send_json(400,{"error":str(error)})
            except sqlite3.Error:
                self.send_json(503,{"error":"Database busy or unavailable."})
    return Handler

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port",type=int,default=8081)
    args=parser.parse_args()
    token=secrets.token_urlsafe(32)
    html=Path(__file__).with_name("dashboard.html").read_text(encoding="utf-8")
    html=html.replace("__AEGIS_DASHBOARD_TOKEN__",token).encode()
    dashboard=Dashboard(Path.home()/"aegis-pki")
    server=ThreadingHTTPServer(("127.0.0.1",args.port),make_handler(dashboard,f"127.0.0.1:{args.port}",token,html))
    print(f"AEGIS teacher test dashboard: http://127.0.0.1:{args.port}",flush=True)
    print("Keep your existing USB v2 server and Windows student agent running separately.",flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

if __name__=="__main__":
    main()
