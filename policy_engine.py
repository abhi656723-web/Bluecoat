import sqlite3
import argparse
import json
from pathlib import Path
from contextlib import closing

DB = Path.home() / "aegis-pki" / "policies.db"

ESSENTIAL_DEVICES = [
    "keyboard",
    "mouse",
    "monitor",
    "approved_lab_ethernet"
]

CUSTOMIZABLE_DEVICES = [
    "microcontroller",
    "usb_serial_adapter",
    "fpga_programmer",
    "android_debugging",
    "plc_controller",
    "drawing_tablet",
    "webcam",
    "printer",
    "approved_usb_storage",
    "approved_accessibility_device"
]

EXAM_MODES = [
    "closed-book",
    "restricted-internet",
    "open-internet"
]


def connect():
    DB.parent.mkdir(parents=True, exist_ok=True)

    db = sqlite3.connect(DB)
    db.execute("PRAGMA foreign_keys = ON")

    db.execute("""
        CREATE TABLE IF NOT EXISTS subjects (
            id INTEGER PRIMARY KEY,
            department TEXT NOT NULL COLLATE NOCASE,
            subject TEXT NOT NULL COLLATE NOCASE,
            UNIQUE(department, subject)
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS permissions (
            subject_id INTEGER NOT NULL,
            peripheral TEXT NOT NULL,
            PRIMARY KEY(subject_id, peripheral),
            FOREIGN KEY(subject_id)
                REFERENCES subjects(id)
                ON DELETE CASCADE
        )
    """)

    db.commit()
    return db


def add_subject(department, subject, peripherals=()):
    with closing(connect()) as db:
        with db:
            result = db.execute("""
                INSERT OR IGNORE INTO subjects
                (department, subject)
                VALUES (?, ?)
            """, (department, subject))

            if result.rowcount:
                subject_id = result.lastrowid

                for peripheral in peripherals:
                    db.execute("""
                        INSERT INTO permissions
                        VALUES (?, ?)
                    """, (subject_id, peripheral))


def initialize():
    add_subject("CSE", "Data Structures Lab")
    add_subject("CSE", "Programming Lab")

    add_subject(
        "CSE",
        "IoT Lab",
        ["microcontroller", "usb_serial_adapter"]
    )

    add_subject(
        "ECE",
        "Digital Electronics Lab",
        ["fpga_programmer"]
    )

    print("AEGIS policy database initialized")


def change_permission(department, subject, peripheral, allow):
    with closing(connect()) as db:
        with db:
            row = db.execute("""
                SELECT id FROM subjects
                WHERE department = ? AND subject = ?
            """, (department, subject)).fetchone()

            if not row:
                raise SystemExit("Subject not found")

            if allow:
                db.execute("""
                    INSERT OR IGNORE INTO permissions
                    VALUES (?, ?)
                """, (row[0], peripheral))
            else:
                db.execute("""
                    DELETE FROM permissions
                    WHERE subject_id = ? AND peripheral = ?
                """, (row[0], peripheral))

    print("Peripheral policy updated")


def generate_policy(department, subject, exam_mode):
    with closing(connect()) as db:
        row = db.execute("""
            SELECT id FROM subjects
            WHERE department = ? AND subject = ?
        """, (department, subject)).fetchone()

        if not row:
            raise SystemExit("Subject not found")

        permissions = db.execute("""
            SELECT peripheral FROM permissions
            WHERE subject_id = ?
            ORDER BY peripheral
        """, (row[0],)).fetchall()

    return {
        "department": department,
        "subject": subject,
        "exam_mode": exam_mode,
        "allowed": ESSENTIAL_DEVICES,
        "approved_equipment_only": [
            item[0] for item in permissions
        ],
        "default_external_peripheral_policy": "deny",
        "unauthorized_storage": "blocked",
        "bluetooth_file_transfer": "blocked",
        "unauthorized_hotspot": "blocked",
        "status": "configuration_only"
    }


def list_subjects():
    with closing(connect()) as db:
        subjects = db.execute("""
            SELECT department, subject
            FROM subjects
            ORDER BY department, subject
        """).fetchall()

    for department, subject in subjects:
        print(f"{department} | {subject}")


parser = argparse.ArgumentParser()
parser.add_argument(
    "action",
    choices=["init", "list", "add", "allow", "deny", "show"]
)
parser.add_argument("department", nargs="?")
parser.add_argument("subject", nargs="?")
parser.add_argument("value", nargs="?")

args = parser.parse_args()

if args.action == "init":
    initialize()

elif args.action == "list":
    list_subjects()

else:
    if not args.department or not args.subject:
        parser.error("Department and subject are required")

    if args.action == "add":
        add_subject(args.department, args.subject)
        print("Subject saved")

    elif args.action in ["allow", "deny"]:
        if args.value not in CUSTOMIZABLE_DEVICES:
            parser.error(
                "Invalid peripheral. Choose from: "
                + ", ".join(CUSTOMIZABLE_DEVICES)
            )

        change_permission(
            args.department,
            args.subject,
            args.value,
            args.action == "allow"
        )

    elif args.action == "show":
        mode = args.value or "closed-book"

        if mode not in EXAM_MODES:
            parser.error("Invalid exam mode")

        print(json.dumps(
            generate_policy(
                args.department,
                args.subject,
                mode
            ),
            indent=4
        ))
