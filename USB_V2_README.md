# AEGIS USB v2 — Windows lab prototype

This additive source package preserves your existing authentication files,
certificates, policy_engine.py, presence.py, device_registry.py and server.py.
It contains no actual keys, certificates, student data, or database snapshots.

## Scope and safety

The adapter controls the **Windows removable disk class** via Deny_Read,
Deny_Write and Deny_Execute. It never disables individual disks, partitions
or USB controllers. It checks for USB boot/system disks before applying a change,
records original values first, and restores only those values on matching exam
end. It rejects profiles requiring special equipment exceptions instead of
pretending to selectively allow storage. Internet, Bluetooth, phone MTP/PTP,
USB tethering and composite HID restrictions are outside this adapter.
Windows Home enforcement is experimental; verify actual access on each target OS.
The sample policy and alert decision do not prove an attempted read or copy.
Detection uses Get-Disk BusType USB and can miss unusual hardware.

The agent currently runs under a local administrator, in a pilot data directory,
not as a hardened service. The teacher command line is a trusted local operator
interface, not a multi-user authenticated teacher dashboard. mTLS authenticates
devices and teacher server, not student persons. A student with admin privileges
can defeat this prototype. Policy and events do not yet have a tamper-evident
store; offline logs are best effort. Use dedicated authorized lab PCs with
ordinary non-admin student accounts for further testing. Do not override managed
GPO without the lab administrator. Do not test on external boot media or while
relying on removable storage. Never distribute CA private keys.

## Install (existing Windows/WSL setup)

1. End any old exam and confirm the old agent restores the original USB
   settings; stop exam_agent.py, usb_monitor.py and usb_event_sender.py with
   Ctrl+C. Stop the previous server.py. If an old manual backup remains,
   restore via the previous usb_enforcer.py restore command as administrator.
   Do not delete backup files or markers manually. Resolve the old session
   before proceeding.
2. Extract the ZIP contents directly into your aegiscyber-repo folder on the
   Windows desktop. The new aegis_usb_v2 folder must be next to policy_engine.py,
   not nested in an extra enclosing ZIP folder.
3. No pip packages are required. Keep the existing teacher PKI and individually
   enrolled LAB-PC-WIN-001 credential. Other Windows PCs each have their own
   locally generated private key and CA-signed certificate. Never share private
   keys or live databases.

From Git Bash in your existing repo:

    cd ~/Desktop/aegiscyber-repo
    python -m unittest discover -s tests -v

These tests use fake hardware, isolated temporary databases and no Windows
registry changes. They do not demonstrate real storage restriction.

### Terminal 1 — Teacher server, regular Git Bash

    python -m aegis_usb_v2.server

Uses existing mTLS server certificate, CA, registry and presence.py. Default
host 192.168.112.1 and port 8000; --host and --port can override, but the
certificate SAN must match the client URL. The legacy /connect and /events/usb
routes remain available; old /exam/policy is deliberately not a v2 route.
Only one server can bind this address/port.

### Terminal 2 — Native Windows student, administrator Git Bash

    python -m aegis_usb_v2.agent

Defaults: enrolled LAB-PC-WIN-001, credential directory
~/aegis-pki/windows-student; persisted state/outbox ~/aegis-pki/usb-v2-client.

Agent polls and scans during active exams, including devices present at
activation. It retains settings through connection failure, keeps pending
USB events in SQLite and resends until acknowledged. Server deduplicates
per-device event IDs. Stop/restart the agent to resume local checks and
queued transmission. Automatic startup is not installed. No WSL host USB.

For another actual Windows lab PC, use its own copy of this package:

    python -m aegis_usb_v2.agent --device LAB-PC-002 --pki "C:/AEGIS/device-pki" --server https://TEACHER-LAN-IP:8000

Replace example device ID/path/IP with independently enrolled values.
Do not share credentials or local state between computers. Provision with
the lab administrator.

### Terminal 3 — Teacher CLI, regular Git Bash

    python -m aegis_usb_v2.teacher start CSE "Data Structures Lab" closed-book --device LAB-PC-WIN-001

Copy the returned EXAM ID. Wait for the agent report:

    python -m aegis_usb_v2.teacher status

CONFIGURED_UNVERIFIED means registry values match; check actual USB reading
and writing with a harmless file before claiming enforcement. A stale
reported_at is not a live readiness indication. Existing presence monitoring
is still useful. ERROR/WAITING means not ready.

Insert a test pen drive; view stored alerts:

    python -m aegis_usb_v2.teacher events

End the same exam (replace EXAM-ID with actual UUID printed at start):

    python -m aegis_usb_v2.teacher end EXAM-ID
    python -m aegis_usb_v2.teacher status

Wait for RELEASED. Reconnect the test drive and verify original access.
A new exam cannot overwrite an unreleased session. For groups, repeat
--device DEVICE-ID for each authorized, enrolled, verified Windows PC.
Teacher deliberately does not target every registry device automatically.

## Status meanings

- WAITING: command queued, not acknowledged.
- CONFIGURED_UNVERIFIED: registry values match, not proof of file denial.
- ERROR: configuration or lifecycle problem.
- WAITING_RELEASE: explicit matching release issued, acknowledgement pending.
- RELEASED: prior values restored and read back, or no changes were made.
  Verify physical access.

Missing, idle, revoked or disconnected responses never trigger release.
Persistent local state is enforced after agent restart. Stale revisions,
unexpected exam IDs and in-place changes are rejected. No policy signatures
separate from mTLS; local state needs protection against rollback in production.

## Exceptional recovery

Only an authorized local admin on a dedicated test PC: issue end at teacher
if possible and stop v2 agent. Inspect local session.json for the real exam ID.
If teacher connectivity is impossible:

    python -m aegis_usb_v2.recovery --confirm-exam EXAM-ID

This is a logged administrator override, not an ordinary student action.
Inform the teacher; explicitly end that same exam before restarting the
agent, and confirm the acknowledgement. Do not delete state or original
values. If access differs from baseline, seek admin help and restart if needed.
Never manually delete registry policy trees.

## Commit source only

Review git status and explicitly add new source/tests. Do not commit PKI,
private keys or live event databases. Existing .gitignore should exclude
*.key, *.crt, *.csr, *.db, *.db-*, __pycache__/ and aegis-pki/. ZIP is a
distribution artifact, not needed in Git.

## Further work

See USB_V2_TEST_PLAN.md. Linux/USBGuard, selective Windows device allowlisting,
portable-phone controls, service deployment, protected local storage, strong
teacher RBAC, policy signing and actual enforcement acknowledgements beyond
registry readback, and Member 4's UI remain separate work. This is a complete
source package for the **core Windows removable-disk pilot**, not a
production-ready universal endpoint platform.
