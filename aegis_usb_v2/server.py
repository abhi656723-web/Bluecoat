"""mTLS teacher server; reuses AEGIS device registry and presence module."""
import argparse
import hashlib
import json
import sqlite3
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from .store import Store

def make_handler(store, authenticate):
    class Handler(BaseHTTPRequestHandler):
        def respond(self, code, data):
            body = json.dumps(data).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path not in ("/connect","/usb/v2/policy","/usb/v2/report","/usb/v2/events","/events/usb"):
                self.send_error(404)
                return
            try:
                cert = self.connection.getpeercert(binary_form=True)
                device = authenticate(hashlib.sha256(cert).hexdigest()) if cert else None
                if device is None:
                    self.send_error(403,"Unregistered or revoked device")
                    return
                size = int(self.headers.get("Content-Length","0"))
                if not 0 < size <= 8192:
                    raise ValueError("Invalid request length")
                data = json.loads(self.rfile.read(size))
                if not isinstance(data, dict):
                    raise ValueError("Object required")
                if self.path == "/connect":
                    result = {"status":"authenticated"}
                elif self.path == "/usb/v2/policy":
                    result = store.command(device)
                elif self.path == "/usb/v2/report":
                    result = {"status":"recorded" if store.report(device,data) else "stale"}
                elif self.path == "/usb/v2/events":
                    fresh = store.event(device,data)
                    if fresh:
                        print(f"USB EVENT {device}: {data['event_type']} | {data['peripheral']} | {data['decision']} | {data['enforcement']}",flush=True)
                    result = {"status":"recorded" if fresh else "duplicate"}
                else:
                    from usb_alerts import record_usb_event
                    result = {"status":"recorded" if record_usb_event(device,data) else "duplicate"}
                result["device_id"] = device
                self.respond(200,result)
            except (ValueError,TypeError,KeyError):
                self.send_error(400,"Invalid request")
            except sqlite3.Error:
                self.send_error(500,"Database unavailable")
    return Handler

def main():
    from presence import authenticate_and_record
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host", default="192.168.112.1")
    p.add_argument("--port", type=int, default=8000)
    pki = Path.home() / "aegis-pki"
    p.add_argument("--pki", type=Path, default=pki)
    args = p.parse_args()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(args.pki/"server.crt"),str(args.pki/"server.key"))
    context.load_verify_locations(str(args.pki/"ca.crt"))
    context.verify_mode = ssl.CERT_REQUIRED
    server = ThreadingHTTPServer((args.host,args.port),make_handler(Store(),authenticate_and_record))
    server.socket = context.wrap_socket(server.socket,server_side=True)
    print(f"AEGIS USB v2 teacher listening https://{args.host}:{args.port}",flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

if __name__ == "__main__":
    main()
