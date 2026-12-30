import ssl
import socket
import platform
import json
import urllib.request
from pathlib import Path

PKI = Path.home() / "aegis-pki"

SERVER = "https://192.168.112.1:8000/connect"

context = ssl.create_default_context(
    cafile=str(PKI / "ca.crt")
)

context.minimum_version = ssl.TLSVersion.TLSv1_2

context.load_cert_chain(
    certfile=str(PKI / "device.crt"),
    keyfile=str(PKI / "device.key")
)

device = {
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
    with urllib.request.urlopen(
        request,
        context=context,
        timeout=5
    ) as response:
        print(response.read().decode())

except Exception as error:
    print("Authentication failed:", error)
