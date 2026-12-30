import ssl
import json
import time
import socket
import platform
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime

SERVER_URL = "https://192.168.112.1:8000/connect"
PKI = Path.home() / "aegis-pki"
INTERVAL = 5

context = ssl.create_default_context(
    cafile=str(PKI / "ca.crt")
)

context.minimum_version = ssl.TLSVersion.TLSv1_2

context.load_cert_chain(
    certfile=str(PKI / "device.crt"),
    keyfile=str(PKI / "device.key")
)

def heartbeat():
    data = json.dumps({
        "hostname": socket.gethostname(),
        "os": platform.system()
    }).encode()

    request = urllib.request.Request(
        SERVER_URL,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    try:
        with urllib.request.urlopen(
            request, context=context, timeout=3
        ) as response:
            result = json.loads(response.read())

            if result.get("status") == "authenticated":
                return "CONNECTED", result.get("device_id")

            return "DENIED", "Authentication rejected"

    except urllib.error.HTTPError as error:
        return "DENIED", str(error)

    except (urllib.error.URLError, OSError) as error:
        return "UNAVAILABLE", str(error)

    except ValueError:
        return "DENIED", "Invalid server response"

print("AEGIS Heartbeat Agent Started")

try:
    while True:
        status, message = heartbeat()
        now = datetime.now().strftime("%H:%M:%S")

        print(f"[{now}] {status}: {message}", flush=True)

        time.sleep(INTERVAL)

except KeyboardInterrupt:
    print("\nAgent stopped")
