from presence import authenticate_and_record
from usb_alerts import record_usb_event
from exam_control import get_exam_state
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path

import ssl
import json
import hashlib
import sqlite3

HOST = "192.168.112.1"
PORT = 8000
PKI = Path.home() / "aegis-pki"


class AegisServer(BaseHTTPRequestHandler):

    def send_json(self, status, data):

        response = json.dumps(data).encode()

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def do_POST(self):

        if self.path not in ["/connect", "/events/usb", "/exam/policy"]:
            self.send_error(404)
            return

        cert = self.connection.getpeercert(binary_form=True)

        if not cert:
            self.send_error(403)
            return

        fingerprint = hashlib.sha256(cert).hexdigest()
        device_id = authenticate_and_record(fingerprint)

        if device_id is None:
            self.send_error(403, "Unregistered device")
            return

        try:
            length = int(self.headers.get("Content-Length", 0))

            if not 0 < length <= 4096:
                self.send_error(400)
                return

            data = json.loads(self.rfile.read(length))

            if not isinstance(data, dict):
                self.send_error(400)
                return

        except (ValueError, TypeError):
            self.send_error(400)
            return

        if self.path == "/exam/policy":
            self.send_json(200, get_exam_state(device_id))
            return

        if self.path == "/events/usb":

            try:
                inserted = record_usb_event(device_id, data)

            except (ValueError, TypeError):
                self.send_error(400, "Invalid USB event")
                return

            except sqlite3.Error:
                self.send_error(500, "Event storage failed")
                return

            self.send_json(200, {
                "status": "recorded" if inserted else "duplicate",
                "device_id": device_id
            })
            return

        print("\n--- AUTHENTICATED DEVICE ---")
        print("Device ID:", device_id)
        print("Hostname:", data.get("hostname"))
        print("OS:", data.get("os"))
        print("TLS:", self.connection.version())

        self.send_json(200, {
            "status": "authenticated",
            "device_id": device_id
        })


context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_2

context.load_cert_chain(
    str(PKI / "server.crt"),
    str(PKI / "server.key")
)

context.load_verify_locations(str(PKI / "ca.crt"))
context.verify_mode = ssl.CERT_REQUIRED

server = HTTPServer((HOST, PORT), AegisServer)

server.socket = context.wrap_socket(
    server.socket, server_side=True
)

print("AEGIS Secure Teacher Server Started")
print(f"Listening on https://{HOST}:{PORT}")
print("Mutual TLS authentication enabled")
print("USB event receiver enabled")

server.serve_forever()
