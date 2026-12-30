import winreg
import ctypes
import json
import sys
import os

from pathlib import Path

DATA = Path.home() / "aegis-pki"
BACKUP = DATA / "usb_policy_backup.json"
POLICY = DATA / "active_policy.json"

KEY = (
    r"SOFTWARE\Policies\Microsoft\Windows"
    r"\RemovableStorageDevices"
    r"\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"
)

SETTINGS = [
    "Deny_Read",
    "Deny_Write",
    "Deny_Execute"
]

VIEW = winreg.KEY_WOW64_64KEY


def require_admin():
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise SystemExit(
            "Run Git Bash as administrator."
        )


def read_settings():
    result = {}

    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            KEY,
            0,
            winreg.KEY_QUERY_VALUE | VIEW
        )

    except FileNotFoundError:
        return {name: None for name in SETTINGS}

    with key:
        for name in SETTINGS:
            try:
                value, kind = winreg.QueryValueEx(key, name)

                if kind != winreg.REG_DWORD:
                    raise ValueError("Unexpected registry type")

                result[name] = value

            except FileNotFoundError:
                result[name] = None

    return result


def write_settings(values):

    with winreg.CreateKeyEx(
        winreg.HKEY_LOCAL_MACHINE,
        KEY,
        0,
        winreg.KEY_SET_VALUE | VIEW
    ) as key:

        for name in SETTINGS:
            value = values[name]

            if value is None:
                try:
                    winreg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass
            else:
                winreg.SetValueEx(
                    key,
                    name,
                    0,
                    winreg.REG_DWORD,
                    value
                )


def apply_policy():

    require_admin()

    if BACKUP.exists():
        raise SystemExit(
            "Existing backup found. Restore first."
        )

    policy = json.loads(
        POLICY.read_text(encoding="utf-8")
    )

    if policy.get("unauthorized_storage") != "blocked":
        raise SystemExit("Storage blocking not requested")

    if policy.get("approved_equipment_only"):
        raise SystemExit(
            "Equipment exceptions require a selective adapter"
        )

    original = read_settings()

    with BACKUP.open("x", encoding="utf-8") as file:
        json.dump(original, file, indent=4)
        file.flush()
        os.fsync(file.fileno())

    try:
        write_settings({
            name: 1 for name in SETTINGS
        })

    except Exception:
        write_settings(original)
        BACKUP.unlink()
        raise

    print("USB policy settings applied")
    print("Actual enforcement requires testing")
    show_status()


def restore_policy():

    require_admin()

    if not BACKUP.exists():
        raise SystemExit("Backup not found")

    original = json.loads(
        BACKUP.read_text(encoding="utf-8")
    )

    write_settings(original)

    BACKUP.unlink()

    print("Original USB policy restored")


def show_status():

    print(json.dumps(read_settings(), indent=4))
    print("Enforcement: NOT VERIFIED")


if len(sys.argv) != 2:
    raise SystemExit(
        "Usage: usb_enforcer.py apply|restore|status"
    )

action = sys.argv[1]

if action == "apply":
    apply_policy()

elif action == "restore":
    restore_policy()

elif action == "status":
    show_status()

else:
    raise SystemExit("Invalid command")
