
from http.server import HTTPServer, BaseHTTPRequestHandler
import json

HOST = "192.168.112.1"
PORT = 8000

class AegisServer(BaseHTTPRequestHandler):

    def do_POST(self):
        if self.path != "/connect":
            self.send_error(404)
            return

        try:
            length = int(self.headers.get("Content-Length", 0))

            if not 0 < length <= 4096:
                self.send_error(400)
                return

            data = json.loads(self.rfile.read(length))

            device_id = data["device_id"]
            hostname = data["hostname"]
            os_name = data["os"]

        except (ValueError, KeyError, TypeError):
            self.send_error(400)
            return

        print("\n--- DEVICE CONNECTED ---")
        print("Device ID:", device_id)
        print("Hostname:", hostname)
        print("OS:", os_name)
        print("IP Address:", self.client_address[0])

        response = json.dumps({
            "status": "connected",
            "message": "AEGIS server received device information"
        }).encode()

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


server = HTTPServer((HOST, PORT), AegisServer)

print("AEGIS Teacher Server Started")
print(f"Listening on {HOST}:{PORT}")

server.serve_forever()