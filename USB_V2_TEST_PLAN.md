# AEGIS USB v2 — end-to-end validation

Use authorized computers and harmless test files on nonessential removable
drives. Record pass/fail/not tested, platform, exam ID, time and evidence.
Do not equate USB insertion with cheating. Restore every test computer.

## A. Software-only checks
Run: python -m unittest discover -s tests -v
Tests use a simulated registry adapter and temporary SQLite files.

## B. Baseline and activation
- [ ] Old test ended, original access restored before v2 starts.
- [ ] Before activation, read existing sample USB file and create a new one.
- [ ] Keyboard/mouse/internal storage/approved connection work.
- [ ] Start one standard programming exam; record returned session ID.
- [ ] Teacher receives CONFIGURED_UNVERIFIED on the intended computer.
- [ ] Actual reading of known sample file is denied.
- [ ] Attempt writing another harmless file to known USB drive letter;
      record specific error, not merely an absent file. With both deny values
      active this tests prevention, not independent causality of each value.
- [ ] Keyboard, mouse, internal SSD and approved network still work.
- [ ] Insert a second test pen drive; verify denial and teacher event.
- [ ] Test removable storage already connected at exam start.
- [ ] Safely remove/eject; verify event.
- [ ] Verify no exam change on an untargeted PC.
- [ ] Start a group with distinct independently enrolled PCs; verify each.
- [ ] Reject a profile requiring unsupported equipment exceptions.

## C. Resilience and security
- [ ] Stop teacher server: USB access remains restricted.
- [ ] Generate USB event while disconnected; restart teacher and verify both
      original detection time and receipt time.
- [ ] Stop student agent; OS restrictions persist.
- [ ] Restart agent; cached exam resumes and reports update.
- [ ] Dedicated test PC reboot: check policy and manually restart agent
      (automatic startup is not included).
- [ ] Revoked device denied; no policy release. Restore test authorization
      to finish normal end sequence.
- [ ] Certificate-less request rejected at TLS.
- [ ] Duplicate event stored once (software test).
- [ ] New exam blocked until prior release acknowledgement (software test).
- [ ] Stale revision / wrong session release rejected (software test).
- [ ] Error is reported rather than false success.

## D. Restore
- [ ] Teacher ends same exam ID.
- [ ] Student restores original values; teacher receives RELEASED.
- [ ] USB read/write return to baseline (which may be restricted by prior
      administrator policies).
- [ ] Repeat start/release with another session.
- [ ] Exceptional recovery reviewed and only performed on dedicated test
      computer with administrator approval. Never discard backup/state.

## E. Not covered by this Windows class-wide adapter
MTP/PTP, USB tethering, unusual storage interfaces, Linux, alternative boot,
admin tampering and device-specific exceptions. Mark unsupported, not passed.
