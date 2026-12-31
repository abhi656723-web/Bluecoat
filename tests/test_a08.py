import json
import tempfile
import time
from datetime import datetime,timezone
from pathlib import Path
import uuid
import unittest
from aegis_usb_v2.store import Store
from aegis_reconnect.store import ReconnectStore
from aegis_reconnect.agent import Heartbeat,local_cache
from aegis_usb_v2.lifecycle import Lifecycle
from aegis_lan.session import Session
from aegis_integrated.radio_session import RadioSession

POLICY={"department":"CSE","subject":"Lab","exam_mode":"closed-book","unauthorized_storage":"blocked",
        "approved_equipment_only":[],"default_external_peripheral_policy":"deny"}
CACHE={k:{"phase":"active","exam_id":"fixture","exam_revision":"1","module_revision":"0","mode":"test"} for k in ("USB","Bluetooth","LAN")}
def uuid4():return str(uuid.uuid4())

class Clock:
    def __init__(self):self.now=time.time()
    def __call__(self):return self.now
    def advance(self,delta):self.now+=delta

class ReconnectTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.path=Path(self.tmp.name)/"db"
        self.store=Store(self.path);self.c=Clock();self.a=ReconnectStore(self.path,self.c);self.d="PC1";self.inst=uuid4()
        self.session=self.store.start([self.d],POLICY)
    def tearDown(self):self.tmp.cleanup()
    def beat(self,outage=None):
        return self.a.heartbeat(self.d,{"instance":self.inst,"cache":CACHE,"outage":outage})
    def row(self):return self.a.snapshot([self.d])[0][self.d]
    def report(self,bt_phase="BLOCKED",lan_phase="CONFIGURED",usb_phase="CONFIGURED_UNVERIFIED"):
        b=self.a.bt.command(self.d);l=self.a.lan.command(self.d);u=self.store.command(self.d)
        self.store.report(self.d,{"exam_id":u["exam_id"],"revision":u["revision"],"phase":usb_phase,"detail":"test"})
        self.a.bt.report(self.d,{**{k:b[k] for k in ("exam_id","exam_revision","bt_revision")},"phase":bt_phase,"detail":"test","inventory":{}})
        self.a.lan.report(self.d,{**{k:l[k] for k in ("exam_id","exam_revision","lan_revision")},"phase":lan_phase,"detail":"test","inventory":{"firewall_ready":True}})
        # Inject deterministic server receipt times for a clock-advanced integration fixture.
        with self.a.db() as db:
            db.execute("UPDATE commands SET reported_at=? WHERE device_id=?",(datetime.fromtimestamp(self.c.now,timezone.utc).isoformat(),self.d))
            for name in ("integrated_bt_report","lan_v1_report"):
                db.execute("UPDATE "+name+" SET observed=? WHERE device_id=?",(self.c.now,self.d))
    def test_timeout_and_new_readback(self):
        self.assertEqual(self.row()["state"],"NOT_SEEN")
        self.beat();self.assertEqual(self.row()["sync"],"SYNC_PENDING")
        self.c.advance(1);self.report();self.assertEqual(self.beat()["sync"],"SYNCHRONIZED")
        self.c.advance(19);self.a.sweep();self.assertEqual(self.row()["state"],"OFFLINE")
        self.assertEqual(self.row()["modules"]["LAN"]["status"],"UNKNOWN_OFFLINE")
        self.beat();self.assertEqual(self.row()["sync"],"SYNC_PENDING")
        self.c.advance(1);self.report();self.assertEqual(self.beat()["sync"],"SYNCHRONIZED")
        self.assertEqual(self.row()["reconnects"],1)
        events=[x["event"] for x in self.a.snapshot([self.d])[1]]
        for e in ("HEARTBEAT LOST","AUTHENTICATED RECONNECT","POLICY SYNCHRONIZED"):self.assertIn(e,events)
    def test_policy_updated_during_outage(self):
        self.beat();self.c.advance(1);self.report();self.beat()
        self.a.test(self.d,"start",30)
        self.assertTrue(self.a.blocked(self.d))
        self.assertEqual(self.beat()["status"],"simulated_outage")
        self.a.lan.bulk(self.session,[self.d],"RESTRICTED_INTERNET",[])
        self.c.advance(31);self.a.sweep();self.assertFalse(self.a.blocked(self.d))
        self.beat();r=self.row()
        self.assertEqual(r["expected"]["lan_revision"],1);self.assertEqual(r["modules"]["LAN"]["status"],"WAITING")
        self.c.advance(1);self.report();self.beat();self.assertEqual(self.row()["sync"],"SYNCHRONIZED")
    def test_end_offline_release_pending(self):
        self.beat();self.c.advance(1);self.report()
        self.a.test(self.d,"start",45);self.store.end(self.session)
        self.c.advance(19);self.a.sweep()
        self.assertEqual(self.row()["expected"]["state"],"ENDED")
        self.assertEqual(self.row()["sync"],"UNKNOWN")
        self.a.test(self.d,"stop");self.beat()
        self.assertEqual(self.row()["sync"],"SYNC_PENDING")
        self.c.advance(1);self.report("RELEASED","RELEASED","RELEASED");self.beat()
        self.assertEqual(self.row()["sync"],"SYNCHRONIZED")
    def test_journal_duplicate_and_short_outage(self):
        self.beat();event={"event_id":uuid4(),"duration":4.1,"attempts":2,"reason":"test","cache":CACHE}
        self.c.advance(5);self.beat(event);self.assertEqual(self.row()["reconnects"],1)
        self.beat(event);self.assertEqual(self.row()["reconnects"],1)
        self.assertEqual(self.row()["last_outage"]["attempts"],2)
    def test_bt_error_not_synchronized(self):
        self.beat();self.c.advance(1);self.report(bt_phase="ERROR");self.beat()
        self.assertEqual(self.row()["sync"],"REVIEW")
        self.assertEqual(self.row()["modules"]["Bluetooth"]["status"],"REVIEW")
        self.a.test(self.d,"start",30) # USB+LAN current, BT independent
    def test_refuses_test_without_readbacks(self):
        self.beat()
        with self.assertRaises(ValueError):self.a.test(self.d,"start",30)
    def test_simulation_only_selected_device(self):
        self.beat();self.c.advance(1);self.report();self.a.test(self.d,"start",30)
        self.assertFalse(self.a.blocked("PC2"))
    def test_idle_heartbeat_not_usb_enforcement(self):
        other="PC2"
        self.a.heartbeat(other,{"instance":uuid4(),"cache":CACHE})
        self.assertEqual(self.a.snapshot([other])[0][other]["sync"],"SYNC_PENDING")
        # No fabricated USB release; idle tracking records only a fetch.
        self.a.note_usb_idle(other)
        self.assertEqual(self.a.snapshot([other])[0][other]["modules"]["USB"]["phase"],"IDLE_PULL")

class FakeClient:
    server="https://127.0.0.1:8000";device="PC1"
    def __init__(self):self.up=False;self.messages=[]
    def post(self,path,data):
        self.messages.append((path,data))
        if not self.up:raise ConnectionError("simulated")
        return {"status":"authenticated","device_id":self.device,"sync":"SYNC_PENDING"}

class JournalTests(unittest.TestCase):
    def test_journal_survives_restart(self):
        with tempfile.TemporaryDirectory() as t:
            home=Path(t);c=Clock();client=FakeClient()
            h=Heartbeat(client,home/"a08",home,c);self.assertFalse(h.tick())
            eid=h.pending["event_id"];c.advance(5);self.assertFalse(h.tick())
            h=Heartbeat(client,home/"a08",home,c)
            self.assertEqual(h.pending["event_id"],eid);client.up=True;c.advance(5);self.assertTrue(h.tick())
            self.assertEqual(client.messages[-1][1]["outage"]["event_id"],eid)
            self.assertEqual(client.messages[-1][1]["outage"]["attempts"],2)
            self.assertIsNone(h.pending)
            self.assertIsNone(json.loads((home/"a08/outage.json").read_text())["pending"])
    def test_cache_marker_not_present(self):
        with tempfile.TemporaryDirectory() as t:self.assertEqual(local_cache(Path(t))["USB"]["phase"],"NOT_SAVED")

class FakeUSB:
    def __init__(self):self.on=False
    def snapshot(self):return {"enabled":self.on}
    def apply(self):self.on=True
    def configured(self):return self.on
    def restore(self,old):self.on=old["enabled"]

class FakeRadio:
    def __init__(self):self.code=0
    def discover(self):return {"R":{"code":self.code,"name":"radio"}}
    def supported(self,d):return True
    def change(self,id,enabled):self.code=0 if enabled else 22

class CachedPolicyTests(unittest.TestCase):
    def test_offline_usb_drift_and_authenticated_release(self):
        with tempfile.TemporaryDirectory() as t:
            adapter=FakeUSB();life=Lifecycle(Path(t),adapter);eid=uuid4()
            cmd={"state":"ACTIVE","exam_id":eid,"revision":1,"policy":POLICY}
            life.handle(cmd);self.assertTrue(adapter.on)
            adapter.on=False;self.assertTrue(life.enforce_cached());self.assertTrue(adapter.on)
            life=Lifecycle(Path(t),adapter);life.enforce_cached()
            with self.assertRaises(RuntimeError):life.handle({"state":"IDLE"})
            self.assertTrue(adapter.on)
            life.handle({"state":"ENDED","exam_id":eid,"revision":2});self.assertFalse(adapter.on)
    def test_bt_exception_suspension_offline(self):
        with tempfile.TemporaryDirectory() as t:
            fake=FakeRadio();r=RadioSession(Path(t),fake);cmd={"exam_id":uuid4(),"exam_revision":1}
            r.begin(cmd);r.suspend(3);r.block()
            self.assertEqual(fake.code,22);self.assertEqual(r.state["suspended"],3)
            r=RadioSession(Path(t),fake);self.assertTrue(r.active())
            r.block();self.assertEqual(fake.code,22)
            r.release({**cmd,"exam_revision":2});self.assertEqual(fake.code,0)
