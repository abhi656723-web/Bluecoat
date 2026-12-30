import sqlite3
import json
import uuid
import sys
import subprocess
from pathlib import Path
from contextlib import closing

DB = Path.home() / "aegis-pki" / "exam_state.db"


def connect():
    db = sqlite3.connect(DB, timeout=5)

    db.execute("""
        CREATE TABLE IF NOT EXISTS exam_state (
            device_id TEXT PRIMARY KEY,
            exam_id TEXT NOT NULL,
            state TEXT NOT NULL,
            policy TEXT NOT NULL
        )
    """)

    db.commit()
    return db


def start_exam(device_id, department, subject, mode):

    result = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).with_name("policy_engine.py")),
            "show", department, subject, mode
        ],
        capture_output=True,
        text=True,
        check=True
    )

    policy = json.loads(result.stdout)

    with closing(connect()) as db:

        with db:

            current = db.execute("""
                SELECT state FROM exam_state
                WHERE device_id = ?
            """, (device_id,)).fetchone()

            if current and current[0] == "ACTIVE":
                raise SystemExit("Exam already active")

            exam_id = str(uuid.uuid4())

            db.execute("""
                INSERT INTO exam_state
                VALUES (?, ?, 'ACTIVE', ?)

                ON CONFLICT(device_id)
                DO UPDATE SET
                    exam_id = excluded.exam_id,
                    state = 'ACTIVE',
                    policy = excluded.policy
            """, (
                device_id,
                exam_id,
                json.dumps(policy)
            ))

    print("Examination activated")
    print("Device:", device_id)
    print("Exam ID:", exam_id)


def end_exam(device_id):

    with closing(connect()) as db:

        with db:

            result = db.execute("""
                UPDATE exam_state
                SET state = 'ENDED'
                WHERE device_id = ?
                AND state = 'ACTIVE'
            """, (device_id,))

            if not result.rowcount:
                raise SystemExit("No active examination")

    print("Examination ended:", device_id)


def get_exam_state(device_id):

    with closing(connect()) as db:

        row = db.execute("""
            SELECT exam_id, state, policy
            FROM exam_state
            WHERE device_id = ?
        """, (device_id,)).fetchone()

    if not row:
        return {"state": "IDLE"}

    return {
        "exam_id": row[0],
        "state": row[1],
        "policy": json.loads(row[2])
    }


if __name__ == "__main__":

    import argparse

    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(
        dest="action", required=True
    )

    start = commands.add_parser("start")
    start.add_argument("device_id")
    start.add_argument("department")
    start.add_argument("subject")
    start.add_argument("mode")

    end = commands.add_parser("end")
    end.add_argument("device_id")

    show = commands.add_parser("show")
    show.add_argument("device_id")

    args = parser.parse_args()

    if args.action == "start":
        start_exam(
            args.device_id,
            args.department,
            args.subject,
            args.mode
        )

    elif args.action == "end":
        end_exam(args.device_id)

    elif args.action == "show":
        print(json.dumps(
            get_exam_state(args.device_id),
            indent=4
        ))
