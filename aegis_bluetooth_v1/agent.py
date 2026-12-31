
import ctypes
import time
from pathlib import Path

from aegis_usb_v2.agent import Client
from . import lockdown
from .permissions import PermissionController
from .telemetry import AgentReporter


SERVER = "https://192.168.112.1:8000"
DEVICE_ID = "LAB-PC-WIN-001"

PKI = Path.home() / "aegis-pki" / "windows-student"

POLL_INTERVAL = 3


class BluetoothAgent:

    def __init__(self):

        self.client = Client(SERVER, PKI, DEVICE_ID)
        self.last_message = None
        self.permissions = PermissionController()
        self.reporter = AgentReporter()

    def log(self, message):

        if message != self.last_message:
            print(message, flush=True)
            self.last_message = message

    def apply(self, command):

        state = command["state"]
        backup = lockdown.load_backup()

        if state == "IDLE":
            self.log("Waiting for examination...")
            return

        session = command["exam_id"]
        revision = command["exam_revision"]

        if backup:

            if backup.get("exam_id") != session:
                raise RuntimeError(
                    "Existing backup belongs to another "
                    "session or manual test."
                )

            if revision < backup["exam_revision"]:
                raise RuntimeError("Stale exam command")

        if state == "ACTIVE":

            if backup and backup["phase"] != "active":
                raise RuntimeError("Recovery pending")

            if backup is None:

                devices = lockdown.discover()

                backup = {
                    "phase": "active",
                    "exam_id": session,
                    "exam_revision": revision,
                    "devices": {}
                }

                for device in devices:

                    code = device["problem_code"]

                    if code not in (0, 22):
                        raise RuntimeError(
                            "Unknown initial adapter state"
                        )

                    backup["devices"][
                        device["instance_id"]
                    ] = {
                        "name": device["name"],
                        "originally_enabled": code == 0
                    }

                lockdown.save_backup(backup)

            self.permissions.apply(command)
            self.log(
                "EXAM ACTIVE | BLUETOOTH "
                + self.permissions.mode
            )

        elif state == "ENDED":

            if backup is not None:

                if revision <= backup["exam_revision"]:
                    raise RuntimeError(
                        "Release revision is not newer"
                    )

                lockdown.restore()

                if lockdown.load_backup() is not None:
                    raise RuntimeError("Recovery incomplete")

            self.permissions = PermissionController()
            self.log("EXAM ENDED | NO ACTIVE LOCKDOWN")

        else:
            raise RuntimeError("Unknown examination state")

    def enforce_cached(self):

        backup = lockdown.load_backup()

        if (
            backup
            and backup.get("exam_id")
            and backup["phase"] == "active"
        ):
            lockdown.enforce()

    def run(self):

        print("AEGIS Bluetooth Student Agent")
        print("Device:", DEVICE_ID)
        print("Server:", SERVER)

        while True:

            try:
                self.permissions.tick()
                if self.permissions.mode == 'BLOCKED':
                    self.enforce_cached()
            except Exception as error:
                print("LOCAL ENFORCEMENT ERROR:", error)

            command = None
            try:

                command = self.client.post(
                    "/bluetooth/v1/policy", {}
                )

                self.apply(command)
                self.reporter.send(self.client, command)

            except Exception as error:

                print("POLICY ERROR:", error)

                try:
                    self.permissions.mode = 'BLOCKED'
                    self.enforce_cached()
                except Exception as local_error:
                    print("LOCAL ERROR:", local_error)
                self.reporter.send(self.client, command, error)

            time.sleep(POLL_INTERVAL)


if __name__ == "__main__":

    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise SystemExit(
            "Run Git Bash as administrator."
        )

    try:
        BluetoothAgent().run()

    except KeyboardInterrupt:
        print(
            "\nAgent stopped. "
            "Existing restrictions retained."
        )
