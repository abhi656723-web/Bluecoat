"""Physical lab-admin emergency removal of AEGIS-owned LAN rules only."""
import argparse
import ctypes
import json
import os
from pathlib import Path
from .session import Session,local_lock
from .windows import Firewall

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data",type=Path,default=Path.home()/"aegis-pki"/"lan-v1-client")
    a=p.parse_args()
    if os.name!="nt" or not ctypes.windll.shell32.IsUserAnAdmin():p.error("Native Windows administrator required.")
    if not (a.data/"owner.json").exists() or not (a.data/"session.json").exists():p.error("Saved AEGIS LAN recovery state not found.")
    print("Use ONLY after the teacher ended the exam, if normal authenticated release cannot be delivered. Stop the student launcher first.")
    if input("Type END EXAM AND REMOVE AEGIS LAN RULES to confirm: ")!="END EXAM AND REMOVE AEGIS LAN RULES":return
    with local_lock(a.data):
        s=json.loads((a.data/"session.json").read_text(encoding="utf-8"))
        ses=Session(a.data,s["teacher"],s["device"])
        # Recovery does not forge an authenticated release acknowledgement.
        if s["phase"]!="released":
            ses.save({**s,"phase":"emergency_released"})
        Firewall(ses.owner).sync([])
        print("AEGIS-owned LAN rules removed and verified absent. Restart student agent after teacher END; wait for authenticated release acknowledgement.")
if __name__=="__main__":main()
