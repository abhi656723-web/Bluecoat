import subprocess
import json
import time
import platform
import socket
import uuid

from pathlib import Path
from datetime import datetime, timezone

DATA = Path.home() / "aegis-pki"
POLICY_FILE = DATA / "active_policy.json"
EVENT_FILE = DATA / "usb-events.jsonl"

DATA.mkdir(parents=True, exist_ok=True)


def load_policy():
    return json.loads(
        POLICY_FILE.read_text(encoding="utf-8")
    )


def scan_windows():
    command = """
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8

    $disks = @(Get-Disk -ErrorAction Stop |
        Where-Object {
            $_.BusType.ToString() -eq 'USB'
        } |
        Select-Object Number, FriendlyName, IsBoot, IsSystem
    )

    ConvertTo-Json -InputObject $disks -Compress
    """

    result = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            command
        ],
        capture_output=True,
        encoding="utf-8",
        check=True,
        timeout=10
    )

    devices = json.loads(result.stdout)

    return {
        str(d["Number"]) + ":" + d["FriendlyName"]: d
        for d in devices
    }


def evaluate_device(device, policy):

    if device["IsBoot"] or device["IsSystem"]:
        return "PROTECTED_SYSTEM_DEVICE"

    if "approved_usb_storage" in policy.get(
        "approved_equipment_only", []
    ):
        return "DEVICE_APPROVAL_REQUIRED"

    return "RESTRICTION_REQUIRED"


def record_event(event_type, device, decision, policy):

    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hostname": socket.gethostname(),
        "os": platform.system(),
        "department": policy["department"],
        "subject": policy["subject"],
        "event": event_type,
        "peripheral": device["FriendlyName"],
        "decision": decision,
        "enforcement": "NOT_VERIFIED"
    }

    with EVENT_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")

    print(json.dumps(event, indent=2), flush=True)


def monitor():

    if platform.system() != "Windows":
        raise SystemExit(
            "This adapter currently supports Windows only."
        )

    policy = load_policy()
    previous = {}

    print("AEGIS USB Security Monitor Started")
    print("Department:", policy["department"])
    print("Subject:", policy["subject"])

    while True:

        try:
            current = scan_windows()

            for key, device in current.items():

                if key not in previous:

                    decision = evaluate_device(
                        device, policy
                    )

                    record_event(
                        "USB_CONNECTED",
                        device,
                        decision,
                        policy
                    )

            for key, device in previous.items():

                if key not in current:

                    record_event(
                        "USB_REMOVED",
                        device,
                        "REMOVED",
                        policy
                    )

            previous = current

        except Exception as error:
            print("Monitoring error:", error)

        time.sleep(2)


if __name__ == "__main__":
    try:
        monitor()
    except KeyboardInterrupt:
        print("\nUSB monitor stopped")
