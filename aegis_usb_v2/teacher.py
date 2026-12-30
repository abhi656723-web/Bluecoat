"""Local administrator CLI: start/end/query. No remote teacher endpoint."""
import argparse
import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from .store import Store

def authorized():
    path = Path.home() / "aegis-pki" / "devices.db"
    if not path.exists():
        raise ValueError("Existing AEGIS device registry not found")
    with sqlite3.connect(path) as db:
        return {row[0] for row in db.execute("SELECT device_id FROM devices WHERE status='authorized'")}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    start = sub.add_parser("start")
    start.add_argument("department")
    start.add_argument("subject")
    start.add_argument("mode", choices=["closed-book","restricted-internet","open-internet"])
    start.add_argument("--device", action="append", required=True,
                       help="Repeat for each verified Windows lab computer")
    end = sub.add_parser("end")
    end.add_argument("exam_id")
    sub.add_parser("status")
    sub.add_parser("events")
    args = parser.parse_args()
    store = Store()
    try:
        if args.action == "start":
            unknown = set(args.device) - authorized()
            if unknown:
                raise ValueError("Devices not authorized: " + ", ".join(sorted(unknown)))
            tool = Path(__file__).resolve().parent.parent / "policy_engine.py"
            policy = subprocess.run([sys.executable,str(tool),"show",args.department,args.subject,args.mode],
                                    capture_output=True,text=True,check=True)
            session = store.start(args.device,json.loads(policy.stdout))
            print("EXAM ID:",session)
            print("Policy queued for:",", ".join(args.device))
            print("Wait for client configuration reports and physical verification.")
        elif args.action == "end":
            store.end(args.exam_id)
            print("Release requested. Wait for RELEASED acknowledgements.")
        elif args.action == "status":
            print(json.dumps(store.status(),indent=2))
        else:
            print(json.dumps(store.events(),indent=2))
    except (ValueError,sqlite3.Error,subprocess.CalledProcessError) as error:
        raise SystemExit(str(error)) from error

if __name__ == "__main__":
    main()
