import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from aegis_usb_v2.store import Store
from aegis_integrated.store import IntegratedStore
from aegis_integrated.radio_session import RadioSession
from aegis_integrated.agent import supervision_violation

POLICY={"department":"CSE","subject":"Lab","exam_mode":"closed-book",
        "unauthorized_storage":"blocked","approved_equipment_only":[],
        "default_external_peripheral_policy":"deny"}
ADDRESS="AABBCCDDEEFF"
TARGET=r"BTHENUM\DEV_AABBCCDDEEFF\7&000"
INV={"bt_ok":True,"local_ok":True,"connected":[ADDRESS],"paired":[ADDRESS],
     "peripherals":[{"connected":True,"pnp_id":TARGET,"address":ADDRESS,"container":"test","name":"Mouse"}],
     "network":[],"usb":[],"fsquirt":False}

class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=Path(self.temp.name)/"store.db"
        self.usb=Store(self.path);self.bt=IntegratedStore(self.path)
        self.device="PC-1";self.exam=self.usb.start([self.device],POLICY)
    def tearDown(self):self.temp.cleanup()
    def report(self,phase,inv=INV,**changes):
        cmd=self.bt.command(self.device)
        d={k:cmd[k] for k in ("exam_id","exam_revision","bt_revision")}
        d.update(phase=phase,detail="test",inventory=inv);d.update(changes)
        return self.bt.report(self.device,d)
    def start_challenge(self):
        self.bt.bulk(self.exam,[self.device],"WINDOW",180)
        self.report("WINDOW_ENABLED")
        return self.bt.request(self.exam,self.device,"mouse",TARGET)["request_id"]
    def test_default_deny_and_release(self):
        self.assertEqual(self.bt.command(self.device)["mode"],"BLOCKED")
        self.report("BLOCKED");self.assertEqual(self.bt.snapshot([self.device])[0][self.device]["health"],"ACKNOWLEDGED")
        self.usb.end(self.exam)
        self.assertEqual(self.bt.command(self.device)["mode"],"ENDED")
        self.report("RELEASED")
        self.assertEqual(self.bt.snapshot([self.device])[0][self.device]["phase"],"RELEASED")
    def test_full_verification(self):
        with self.assertRaises(ValueError):self.bt.request(self.exam,self.device,"mouse",TARGET)
        req=self.start_challenge()
        cmd=self.bt.command(self.device)
        self.assertEqual(cmd["mode"],"TEST")
        self.report("TEST_RUNNING")
        data={"exam_id":self.exam,"request_id":req,"bt_revision":cmd["bt_revision"],"status":"PASS","detail":"matched raw source"}
        self.assertEqual(self.bt.result(self.device,data)["status"],"recorded")
        self.assertEqual(self.bt.result(self.device,data)["status"],"duplicate")
        self.assertEqual(self.bt.command(self.device)["mode"],"BLOCKED")
        with self.assertRaises(ValueError):self.bt.approve(self.exam,self.device,req,120)
        self.report("BLOCKED")
        self.bt.approve(self.exam,self.device,req,120)
        self.assertEqual(self.bt.command(self.device)["mode"],"SUPERVISED")
        self.assertEqual(self.bt.command(self.device)["params"]["address"],ADDRESS)
        self.report("SUPERVISED_ENABLED")
        with patch("aegis_integrated.store.time.time",return_value=time.time()+121):
            self.assertEqual(self.bt.command(self.device)["mode"],"BLOCKED")
            self.assertNotEqual(self.bt.snapshot([self.device])[0][self.device]["health"],"ACKNOWLEDGED")
    def test_invalid_and_stale(self):
        self.bt.bulk(self.exam,[self.device],"WINDOW",60)
        self.assertEqual(self.report("WINDOW_ENABLED",bt_revision=0)["status"],"stale")
        with self.assertRaises(ValueError):self.bt.request(self.exam,self.device,"mouse",TARGET)
        self.report("WINDOW_ENABLED",inv={**INV,"connected":[]})
        with self.assertRaises(ValueError):self.bt.request(self.exam,self.device,"mouse",TARGET)
        self.report("WINDOW_ENABLED")
        req=self.bt.request(self.exam,self.device,"mouse",TARGET)["request_id"]
        old=self.bt.command(self.device)["bt_revision"]
        self.bt.bulk(self.exam,[self.device],"BLOCKED",60)
        self.assertEqual(self.bt.result(self.device,{"exam_id":self.exam,"request_id":req,"bt_revision":old,"status":"PASS","detail":"late"})["status"],"stale")
        with self.assertRaises(ValueError):self.bt.approve(self.exam,self.device,req,120)
    def test_bulk_400_atomic(self):
        ids=[f"LAB-{i}" for i in range(400)];session=self.usb.start(ids,POLICY)
        self.assertEqual(self.bt.bulk(session,ids,"WINDOW",60)["updated"],400)
        self.assertEqual(self.bt.command(ids[-1])["mode"],"WINDOW")
        self.assertEqual(self.bt.command(self.device)["mode"],"BLOCKED")
        with self.assertRaises(ValueError):self.bt.bulk(session,[ids[0],self.device],"OPEN",60)
        self.assertEqual(self.bt.command(ids[0])["mode"],"WINDOW")

class FakeRadio:
    def __init__(self):self.devices={"A":{"name":"A","code":0},"B":{"name":"B","code":22}}
    def discover(self):return {k:dict(v) for k,v in self.devices.items()}
    def supported(self,d):return True
    def change(self,id,enabled):self.devices[id]["code"]=0 if enabled else 22

class RadioTests(unittest.TestCase):
    def test_snapshot_restore(self):
        with tempfile.TemporaryDirectory() as t:
            r=FakeRadio();s=RadioSession(t,r)
            cmd={"exam_id":"test","exam_revision":1}
            s.begin(cmd);s.block()
            self.assertEqual([d["code"] for d in r.devices.values()],[22,22])
            s.enable();s.suspend(1)
            s=RadioSession(t,r);self.assertTrue(s.active())
            self.assertEqual(s.state["suspended"],1)
            s.block();s.release({"exam_id":"test","exam_revision":2})
            self.assertEqual([d["code"] for d in r.devices.values()],[0,22])
            self.assertFalse(s.active())
    def test_supervision(self):
        p={"address":ADDRESS,"baseline":[ADDRESS]}
        self.assertEqual(supervision_violation("TEST",INV,INV,p),"")
        self.assertTrue(supervision_violation("TEST",{**INV,"connected":[ADDRESS,"OTHER"]},INV,p))
        self.assertTrue(supervision_violation("TEST",INV,{**INV,"fsquirt":True},p))
        self.assertTrue(supervision_violation("SUPERVISED",{**INV,"bt_ok":False},INV,p))
        self.assertTrue(supervision_violation("SUPERVISED",{**INV,"paired":[ADDRESS,"OTHER"]},INV,p))

if __name__=="__main__":unittest.main()
