import socket
import platform
import json
import urllib.request

SERVER = "http://192.168.112.1:8000/connect"

device = {
    "device_id": "LAB-PC-001",
    "hostname": socket.gethostname(),
    "os": platform.system()
}

request = urllib.request.Request(
    SERVER,
    data=json.dumps(device).encode(),
    headers={"Content-Type": "application/json"},
    method="POST"
)

try:
    with urllib.request.urlopen(request, timeout=5) as response:
        print(response.read().decode())

except Exception as error:
    print("Connection failed:", error)
