import json
import tempfile
import unittest
import uuid
from pathlib import Path
from aegis_usb_v2.store import Store
from aegis_usb_v2.lifecycle import Lifecycle
from aegis_usb_v2.agent import Outbox
from aegis_usb_v2.windows import DENY, VALUES

POLICY={"department":"CSE","subject":"Data Structures Lab","exam_mode":"closed-book",
        "unauthorized_storage":"blocked","approved_equipment_only":[],
        "default_external_peripheral_policy":"deny"}
class FakeAdapter:
    def __init__(self):
        self.values={VALUES[0]:0, VALUES[1]:None, VALUES[2]:1}
        self.fail_restore=False
    def snapshot(self):
        return self.values.copy()
    def configured(self):
        return self.values==DENY
    def apply(self):
        self.values=DENY.copy()
    def restore(self, original):
        if self.fail_restore:
            raise RuntimeError("test restore failed")
        self.values=original.copy()

class USBTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.store=Store(self.root/"teacher.db")
        self.adapter=FakeAdapter()
        self.life=Lifecycle(self.root/"student",self.adapter)
    def start(self):
        session=self.store.start(["PC1","PC2"],POLICY)
        return session,self.store.command("PC1")
    def report(self,cmd,phase):
        return self.store.report("PC1",{"exam_id":cmd["exam_id"],"revision":cmd["revision"],
                                       "phase":phase,"detail":"test"})
    def test_start_release_preserves_original(self):
        original=self.adapter.snapshot()
        session,cmd=self.start()
        self.assertEqual(self.life.handle(cmd),"CONFIGURED_UNVERIFIED")
        self.assertTrue(self.adapter.configured())
        self.assertTrue(self.report(cmd,"CONFIGURED_UNVERIFIED"))
        self.store.end(session)
        end=self.store.command("PC1")
        self.assertEqual(self.life.handle(end),"RELEASED")
        self.assertEqual(self.adapter.snapshot(),original)
        self.assertTrue(self.report(end,"RELEASED"))
        self.assertEqual(self.store.status()[0]["phase"],"RELEASED")
    def test_idle_does_not_release(self):
        _,cmd=self.start()
        self.life.handle(cmd)
        with self.assertRaises(RuntimeError):
            self.life.handle({"state":"IDLE"})
        self.assertTrue(self.adapter.configured())
    def test_restart_and_drift(self):
        _,cmd=self.start()
        self.life.handle(cmd)
        new=Lifecycle(self.root/"student",self.adapter)
        self.adapter.values[VALUES[0]]=0
        self.assertTrue(new.enforce_cached())
        self.assertTrue(self.adapter.configured())
    def test_duplicate_active_does_not_overwrite_original(self):
        original=self.adapter.snapshot()
        session,cmd=self.start()
        self.life.handle(cmd)
        self.life.handle(cmd)
        self.store.end(session)
        self.life.handle(self.store.command("PC1"))
        self.assertEqual(self.adapter.snapshot(),original)
    def test_stale_active_after_end(self):
        session,cmd=self.start()
        self.life.handle(cmd)
        self.store.end(session)
        self.life.handle(self.store.command("PC1"))
        with self.assertRaises(RuntimeError):
            self.life.handle(cmd)
    def test_wrong_session_release_denied(self):
        _,cmd=self.start()
        self.life.handle(cmd)
        with self.assertRaises(RuntimeError):
            self.life.handle({"state":"ENDED","exam_id":str(uuid.uuid4()),"revision":2})
        self.assertTrue(self.adapter.configured())
    def test_group_and_no_overwrite_unacknowledged(self):
        session,cmd=self.start()
        self.assertEqual(self.store.command("PC2")["exam_id"],session)
        self.assertEqual(self.store.command("PC3"),{"state":"IDLE"})
        self.store.end(session)
        with self.assertRaises(ValueError):
            self.store.start(["PC1"],POLICY)
        end=self.store.command("PC1")
        self.assertEqual(self.life.handle(end),"RELEASED")
        self.report(end,"RELEASED")
        self.assertNotEqual(self.store.start(["PC1"],POLICY),session)
    def test_unsupported_equipment(self):
        with self.assertRaises(ValueError):
            self.store.start(["PC1"],dict(POLICY,approved_equipment_only=["approved_usb_storage"]))
    def test_failed_restore_keeps_backup(self):
        session,cmd=self.start()
        self.life.handle(cmd)
        self.store.end(session)
        self.adapter.fail_restore=True
        with self.assertRaises(RuntimeError):
            self.life.handle(self.store.command("PC1"))
        self.assertEqual(self.life.load()["phase"],"releasing")
        self.assertIsNotNone(self.life.load()["original"])
        self.adapter.fail_restore=False
        self.assertEqual(self.life.handle(self.store.command("PC1")),"RELEASED")
    def test_event_dedup_and_outbox(self):
        session,_=self.start()
        event={"event_id":str(uuid.uuid4()),"exam_id":session,"event_type":"USB_CONNECTED",
               "peripheral":"Test USB","occurred_at":"2026-12-30T12:00:00+00:00",
               "decision":"RESTRICTION_REQUIRED","enforcement":"CONFIGURED_UNVERIFIED"}
        outbox=Outbox(self.root/"outbox.db")
        outbox.add(event)
        self.assertEqual(outbox.pending(),[event])
        self.assertTrue(self.store.event("PC1",event))
        self.assertFalse(self.store.event("PC1",event))
        outbox.delivered(event["event_id"])
        self.assertEqual(outbox.pending(),[])
        self.assertEqual(len(self.store.events()),1)
        self.assertEqual(self.store.events()[0]["device_id"],"PC1")
    def test_stale_report_rejected(self):
        session,cmd=self.start()
        self.store.end(session)
        self.assertFalse(self.report(cmd,"CONFIGURED_UNVERIFIED"))

if __name__ == "__main__":
    unittest.main()
