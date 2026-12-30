import ssl
import json
import time
import urllib.request
import subprocess
import ctypes
import sys
import os
import uuid

from pathlib import Path

DATA = Path.home() / "aegis-pki"
PKI = DATA / "windows-student"

POLICY_FILE = DATA / "active_policy.json"
STATE_FILE = DATA / "student_exam_state.json"
BACKUP_FILE = DATA / "usb_policy_backup.json"

ENFORCER = Path(__file__).with_name("usb_enforcer.py")

SERVER = "https://192.168.112.1:8000/exam/policy"

if not ctypes.windll.shell32.IsUserAnAdmin():
    raise SystemExit("Run the exam agent as administrator")

context = ssl.create_default_context(
    cafile=str(PKI / "ca.crt")
)

context.minimum_version = ssl.TLSVersion.TLSv1_2

context.load_cert_chain(
    str(PKI / "device.crt"),
    str(PKI / "device.key")
)


def save_json(path, data):

    temp = path.with_suffix(".tmp")

    with temp.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)
        file.flush()
        os.fsync(file.fileno())

    os.replace(temp, path)


def local_state():

    if STATE_FILE.exists():
        return json.loads(
            STATE_FILE.read_text(encoding="utf-8")
        )

    return None


def run_enforcer(action):

    subprocess.run(
        [sys.executable, str(ENFORCER), action],
        check=True
    )


def activate_exam(exam_id, policy):

    state = local_state()

    if state:

        if state["exam_id"] != exam_id:
            raise RuntimeError(
                "Previous examination requires resolution"
            )

        if state["phase"] == "applied":

            if not BACKUP_FILE.exists():
                raise RuntimeError("USB backup missing")

            return

        if state["phase"] != "applying":
            raise RuntimeError("Unexpected local exam state")

        if BACKUP_FILE.exists():
            raise RuntimeError(
                "Interrupted enforcement requires admin review"
            )

    elif BACKUP_FILE.exists():

        raise RuntimeError(
            "Existing manual backup. Restore it first."
        )

    if policy.get("unauthorized_storage") != "blocked":
        raise RuntimeError("Unsupported storage policy")

    if policy.get("approved_equipment_only"):
        raise RuntimeError(
            "Equipment exceptions not supported by this adapter"
        )

    save_json(STATE_FILE, {
        "exam_id": exam_id,
        "phase": "applying"
    })

    save_json(POLICY_FILE, policy)

    run_enforcer("apply")

    save_json(STATE_FILE, {
        "exam_id": exam_id,
        "phase": "applied"
    })

    print("EXAM POLICY APPLIED")
    print("Subject:", policy["subject"])


def end_exam(exam_id):

    state = local_state()

    if state is None:
        return

    if state["exam_id"] != exam_id:
        raise RuntimeError("Exam ID does not match")

    if BACKUP_FILE.exists():

        save_json(STATE_FILE, {
            "exam_id": exam_id,
            "phase": "releasing"
        })

        run_enforcer("restore")

    elif state["phase"] in ["applied", "releasing"]:

        raise RuntimeError(
            "Backup missing. Administrator review required."
        )

    STATE_FILE.unlink()

    print("EXAM ENDED")
    print("Previous settings restored or no changes required")


print("AEGIS Automatic Exam Agent Started")

while True:

    try:
        request = urllib.request.Request(
            SERVER,
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST"
        )

        with urllib.request.urlopen(
            request,
            context=context,
            timeout=5
        ) as response:

            command = json.loads(response.read())

        state = command.get("state")

        if state == "ACTIVE":

            exam_id = str(uuid.UUID(command["exam_id"]))

            activate_exam(
                exam_id,
                command["policy"]
            )

        elif state == "ENDED":

            exam_id = str(uuid.UUID(command["exam_id"]))
            end_exam(exam_id)

        elif state == "IDLE":

            if local_state():
                print(
                    "Local exam exists. Restrictions retained."
                )

    except Exception as error:

        print("Agent notice:", error)
        print("No automatic release performed")

    time.sleep(5)
