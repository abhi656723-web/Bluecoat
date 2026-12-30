"""Exceptional local admin recovery. Stop agent; end exam at teacher first."""
import argparse
import ctypes
import json
import platform
from pathlib import Path
from datetime import datetime, timezone
from .lifecycle import Lifecycle
from .windows import WindowsAdapter

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data",type=Path,default=Path.home()/"aegis-pki"/"usb-v2-client")
    p.add_argument("--confirm-exam",required=True)
    args=p.parse_args()
    if platform.system()!="Windows" or not ctypes.windll.shell32.IsUserAnAdmin():
        raise SystemExit("Authorized local Windows administrator required")
    life=Lifecycle(args.data,WindowsAdapter())
    state=life.load()
    if not state or state["exam_id"]!=args.confirm_exam:
        raise SystemExit("Matching exam state not found")
    if state["phase"]=="released":
        raise SystemExit("Already released; no policy changed")
    revision=state["revision"]+(0 if state["phase"]=="releasing" else 1)
    print("Restoring saved settings only. Teacher must explicitly end this exam.")
    result=life.handle({"state":"ENDED","exam_id":state["exam_id"],"revision":revision})
    with (args.data/"recovery.jsonl").open("a",encoding="utf-8") as f:
        f.write(json.dumps({"exam_id":state["exam_id"],"revision":revision,"action":"LOCAL_ADMIN_RECOVERY",
                            "time":datetime.now(timezone.utc).isoformat()})+"\n")
    print(result+" — verify physical access; inform teacher")

if __name__=="__main__":
    main()
