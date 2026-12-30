# AEGIS USB v2 — Local teacher test dashboard

Add-on for the working AEGIS_USB_Module_v2 package. Extract into the existing
Desktop/aegiscyber-repo folder so dashboard.py and dashboard.html are inside
aegis_usb_v2 next to agent.py and server.py. No pip installations required.
This ZIP contains no credentials or live databases.

Keep two existing components running:
1. Teacher Git Bash: cd ~/Desktop/aegiscyber-repo; python -m aegis_usb_v2.server
2. Student administrator Git Bash: cd ~/Desktop/aegiscyber-repo; python -m aegis_usb_v2.agent

Third regular Git Bash:
    cd ~/Desktop/aegiscyber-repo
    python -m aegis_usb_v2.dashboard

Open http://127.0.0.1:8081 in your browser (use the exact printed URL).
If occupied: python -m aegis_usb_v2.dashboard --port 8082

Pick a standard lab subject (e.g. CSE / Data Structures Lab), select the
registered Windows computer LAB-PC-WIN-001 in the Device Registry, and
confirm Start exam. Wait for the report. Test actual USB read/write before
marking results. View authenticated USB events and compare detected and received
times. Click End exam on the matching session; wait for RELEASED and test
normal access. The manual checklist can record pass/fail and export JSON.
Its results stay in the local browser, not the teacher database.

The dashboard updates every three seconds. It works against the real SQLite
registry, subject permissions, presence, USB v2 session and event stores.
A computer may appear offline or never connected if its agent is stopped.
Ending a session is an instruction, not confirmation of actual restoration.
The adapter refuses specialty equipment exceptions. Exam mode is metadata for
this USB module, not an internet or Bluetooth restriction. Revocation blocks
future device authentication, including delivery of release instructions.
Reactivate a test device before attempting a regular release.

This dashboard binds only to 127.0.0.1, uses a process-local request token,
rejects other Host/Origin values, and does not run arbitrary shell commands.
It is a **trusted local teacher testing interface**; not a remote multi-user
teacher dashboard, production RBAC system, or new USB enforcement engine.
Do NOT expose it on a LAN/public reverse proxy. Keep the existing separate
student mTLS service for registered agents. Use only dedicated authorized
test computers with recovery available; do not abandon an active exam.

Validation: backend/dashboard API integration with a temporary fixture passed
start/end, database status and event retrieval, unsupported profile and
revoked-device rejection, token and cross-origin rejection, revoke/reactivate.
JavaScript syntax checked. Real browser layout/runtime and actual Windows
hardware must still be verified on your installation (the build environment's
Chromium executable was unavailable).
