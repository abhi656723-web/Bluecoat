
import time
from . import lockdown


class PermissionController:

    def __init__(self):
        self.revision = -1
        self.session = None
        self.mode = "BLOCKED"
        self.deadline = None

    def block(self):
        lockdown.enforce()
        self.mode = "BLOCKED"
        self.deadline = None

    def enable(self):

        backup = lockdown.load_backup()

        if not backup or backup["phase"] != "active":
            raise RuntimeError("No active exam backup")

        devices = lockdown.discover()

        for device in devices:

            device_id = device["instance_id"]
            code = device["problem_code"]

            if device_id not in backup["devices"]:

                if code not in (0, 22):
                    raise RuntimeError("Unknown adapter state")

                backup["devices"][device_id] = {
                    "name": device["name"],
                    "originally_enabled": code == 0
                }

                lockdown.save_backup(backup)

            if code == 22:
                lockdown.change_state(device_id, True)
                print("ENABLED:", device["name"], flush=True)

            elif code != 0:
                raise RuntimeError("Adapter unavailable")

        if any(
            d["problem_code"] != 0
            for d in lockdown.discover()
        ):
            raise RuntimeError("Bluetooth enable verification failed")

    def apply(self, command):

        session = command["exam_id"]
        revision = command["bluetooth_revision"]
        mode = command["mode"]

        if session != self.session:
            self.session = session
            self.revision = -1
            self.deadline = None
            self.mode = "BLOCKED"

        if revision < self.revision:
            self.block()
            raise RuntimeError("Stale Bluetooth permission")

        self.revision = revision

        if mode == "BLOCKED":
            self.block()
            return

        if mode == "VERIFY":

            expiry = command.get("expires_at")

            if not isinstance(expiry, (int, float)):
                self.block()
                raise RuntimeError("Invalid expiry")

            remaining = min(120, expiry - time.time())

            if remaining <= 0:
                self.block()
                return

            deadline = time.monotonic() + remaining

            if self.mode == "VERIFY" and self.deadline is not None:
                deadline = min(deadline, self.deadline)

            self.deadline = deadline
            self.enable()
            self.mode = "VERIFY"

        elif mode == "UNRESTRICTED":

            self.enable()
            self.mode = "UNRESTRICTED"
            self.deadline = None

        else:
            self.block()
            raise RuntimeError("Invalid permission mode")

    def tick(self):

        if self.mode == "VERIFY":

            if time.monotonic() >= self.deadline:
                self.block()
                print("VERIFICATION EXPIRED", flush=True)
