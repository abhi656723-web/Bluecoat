"""Durable local exam state. Never release on an idle response or network loss."""
import json
import os
from pathlib import Path
from .protocol import validate_command

def atomic_json(path, data):
    tmp = path.with_suffix(".tmp")
    with tmp.open("w",encoding="utf-8") as f:
        json.dump(data,f,indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp,path)

class Lifecycle:
    def __init__(self, folder, adapter):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True,exist_ok=True)
        self.path = self.folder / "session.json"
        self.adapter = adapter

    def load(self):
        if self.path.exists():
            return json.loads(self.path.read_text(encoding="utf-8"))
        return None

    def save(self, state):
        atomic_json(self.path,state)

    def configured(self):
        state = self.load()
        return bool(state and state["phase"] == "applied" and self.adapter.configured())

    def enforce_cached(self):

        state = self.load()

        if not state or state["phase"] not in (
            "applying", "applied"
        ):
            return False

        drift = not self.adapter.configured()

        if drift and state["phase"] == "applied":
            state["phase"] = "applying"
            self.save(state)

        if drift:
            self.adapter.apply()

        if not self.adapter.configured():
            raise RuntimeError("USB policy not configured")

        if state["phase"] == "applying":

            connected = self.adapter.scan()

            if connected:
                raise RuntimeError(
                    "PRE-EXAM CHECK FAILED: "
                    "Safely eject all USB storage devices "
                    "before starting the examination."
                )

            state["phase"] = "applied"
            self.save(state)

        return drift

    def handle(self, cmd):
        cmd = validate_command(cmd)
        state = self.load()
        if cmd["state"] == "IDLE":
            if state and state["phase"] != "released":
                raise RuntimeError("Server idle; retained previous exam settings")
            return None

        session, rev = cmd["exam_id"], cmd["revision"]
        if state:
            if rev < state["revision"]:
                raise RuntimeError("Stale command")
            if session != state["exam_id"] and state["phase"] != "released":
                raise RuntimeError("Previous exam needs an acknowledged release")
            if session != state["exam_id"] and rev <= state["revision"]:
                raise RuntimeError("New exam revision must increase")

        if cmd["state"] == "ACTIVE":
            if state and state["exam_id"] == session:
                if state["phase"] in ("released","releasing") or rev != state["revision"]:
                    raise RuntimeError("Unexpected active command for this session")
                if state["policy"] != cmd["policy"]:
                    raise RuntimeError("In-place policy changes not permitted")
            else:
                # Snapshot and marker are a single durable record BEFORE any write.
                state = {"exam_id":session,"revision":rev,"phase":"applying",
                         "policy":cmd["policy"],"original":self.adapter.snapshot()}
                self.save(state)
            self.enforce_cached()
            return "CONFIGURED_UNVERIFIED"

        # Explicit END only; same authenticated session and nonstale revision.
        if not state or state["exam_id"] != session:
            # This device never applied this session. Do not change settings.
            self.save({"exam_id":session,"revision":rev,"phase":"released","original":None})
            return "RELEASED"
        if state["phase"] == "released":
            if rev != state["revision"]:
                raise RuntimeError("Unexpected release revision")
            return "RELEASED"
        if rev <= state["revision"] and state["phase"] != "releasing":
            raise RuntimeError("Release must have a newer revision")
        state["revision"] = rev
        state["phase"] = "releasing"
        self.save(state)
        self.adapter.restore(state["original"])
        state["phase"] = "released"
        self.save(state)
        return "RELEASED"
