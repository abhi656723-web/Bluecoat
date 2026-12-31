
import argparse
import ctypes
import json
import os
import time
from pathlib import Path

from .windows import BluetoothAdapter


DATA = Path.home() / "aegis-pki" / "bluetooth-v1"
BACKUP = DATA / "adapter_backup.json"

adapter = BluetoothAdapter()


def save_backup(state):
    DATA.mkdir(parents=True, exist_ok=True)

    temporary = BACKUP.with_suffix(".tmp")

    with temporary.open("w", encoding="utf-8") as file:
        json.dump(state, file, indent=4)
        file.flush()
        os.fsync(file.fileno())

    os.replace(temporary, BACKUP)


def load_backup():
    if not BACKUP.exists():
        return None

    return json.loads(
        BACKUP.read_text(encoding="utf-8")
    )


def discover():
    candidates = adapter.discover()

    # Only operate on recognized Bluetooth radio drivers.
    unknown = [
        d for d in candidates
        if str(d.get("service")).upper() != "BTHUSB"
    ]

    if unknown:
        raise RuntimeError(
            "Unsupported Bluetooth adapter detected. "
            "Manual review required."
        )

    return candidates


def change_state(instance_id, enabled):
    safe_id = instance_id.replace("'", "''")

    action = (
        "Enable-PnpDevice"
        if enabled
        else "Disable-PnpDevice"
    )

    adapter.powershell(
        f"{action} -InstanceId '{safe_id}' "
        "-Confirm:$false -ErrorAction Stop"
    )


def enforce():
    state = load_backup()

    if state is None or state["phase"] != "active":
        raise RuntimeError("No active Bluetooth lockdown")

    devices = discover()

    for device in devices:

        device_id = device["instance_id"]
        code = device["problem_code"]

        if device_id not in state["devices"]:

            if code not in (0, 22):
                raise RuntimeError(
                    "Unknown adapter state: " + device_id
                )

            state["devices"][device_id] = {
                "name": device["name"],
                "originally_enabled": code == 0
            }

            # Save before modifying hardware.
            save_backup(state)

        if code != 22:
            change_state(device_id, False)
            print("BLOCKED:", device["name"], flush=True)

    current = discover()

    if any(d["problem_code"] != 22 for d in current):
        raise RuntimeError("Bluetooth lockdown verification failed")


def start():
    if BACKUP.exists():
        raise RuntimeError(
            "Previous session exists. Restore it first."
        )

    devices = discover()
    state = {"phase": "active", "devices": {}}

    for device in devices:

        code = device["problem_code"]

        if code not in (0, 22):
            raise RuntimeError("Unknown initial adapter state")

        state["devices"][device["instance_id"]] = {
            "name": device["name"],
            "originally_enabled": code == 0
        }

    save_backup(state)
    enforce()

    print("BLUETOOTH LOCKDOWN ACTIVE")


def monitor():
    state = load_backup()

    if not state or state["phase"] != "active":
        raise RuntimeError("Start lockdown first")

    print("Monitoring Bluetooth adapters...")
    print("Ctrl+C stops monitoring, not lockdown.")

    try:
        while True:
            state = load_backup()

            if not state or state["phase"] != "active":
                print("Monitoring ended.")
                break

            try:
                enforce()
            except Exception as error:
                print("ENFORCEMENT ERROR:", error)

            time.sleep(3)

    except KeyboardInterrupt:
        print("Monitor stopped. Lockdown retained.")


def restore():
    state = load_backup()

    if state is None:
        print("No active backup found.")
        return

    state["phase"] = "restoring"
    save_backup(state)

    current = {
        d["instance_id"]: d
        for d in discover()
    }

    pending = []

    for device_id, original in state["devices"].items():

        if device_id not in current:
            pending.append(original["name"])
            continue

        enabled = original["originally_enabled"]
        expected = 0 if enabled else 22

        if current[device_id]["problem_code"] != expected:
            change_state(device_id, enabled)

        verified = {
            d["instance_id"]: d
            for d in discover()
        }

        if (
            device_id not in verified
            or verified[device_id]["problem_code"] != expected
        ):
            pending.append(original["name"])
            continue

        print("RESTORED:", original["name"])

    if pending:
        print("Recovery pending:", pending)
        print("Reconnect missing adapters and retry.")
        return

    BACKUP.unlink()
    print("BLUETOOTH RESTORATION COMPLETE")


def status():
    print(json.dumps(discover(), indent=4))
    print("\nSaved session:")
    print(json.dumps(load_backup(), indent=4))


if __name__ == "__main__":

    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise SystemExit("Administrator privileges required")

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "action",
        choices=["start", "monitor", "restore", "status"]
    )

    args = parser.parse_args()

    actions = {
        "start": start,
        "monitor": monitor,
        "restore": restore,
        "status": status
    }

    actions[args.action]()
