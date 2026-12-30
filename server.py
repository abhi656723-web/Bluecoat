from presence import authenticate_and_record
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
import ssl
import json
import hashlib

HOST = "192.168.112.1"
PORT = 8000
PKI = Path.home() / "aegis-pki"

certificate = (PKI / "device.crt").read_text()
der = ssl.PEM_cert_to_DER_cert(certificate)

REGISTERED_DEVICES = {
    hashlib.sha256(der).hexdigest(): "LAB-PC-001"
}

class AegisServer(BaseHTTPRequestHandler):

    def do_POST(self):
        if self.path != "/connect":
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

        print("\n--- AUTHENTICATED DEVICE ---")
        print("Device ID:", device_id)
        print("Hostname:", data.get("hostname"))
        print("OS:", data.get("os"))
        print("TLS:", self.connection.version())
        print("Authentication: SUCCESS")

        response = json.dumps({
            "status": "authenticated",
            "device_id": device_id
        }).encode()

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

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

server.serve_forever()
