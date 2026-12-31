from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
import time
import json
from copy import deepcopy
from ipaddress import ip_address
from aegis_lan.policy import plan,allowed_by_plan,interval,merge,difference,teacher_host,trusted_hosts
from aegis_lan.windows import Firewall,healthy
from aegis_lan.session import Session
from aegis_lan.agent import Agent,summarize
from aegis_lan.store import LanStore
from aegis_usb_v2.store import Store

T="192.168.112.1"
EXTRA="192.168.112.10"
POLICY={"department":"CSE","subject":"Demo","exam_mode":"closed-book",
        "unauthorized_storage":"blocked","approved_equipment_only":[],"default_external_peripheral_policy":"deny"}

class PlannerTests(TestCase):
    def test_closed_teacher_and_loopback(self):
        deny=plan("CLOSED_BOOK",T,[],[])
        for addr in (T,"127.0.0.1","::1"):self.assertTrue(allowed_by_plan(addr,deny),addr)
        for addr in ("192.168.112.2","8.8.8.8","1.1.1.1","2001:4860:4860::8888","fe80::1","::ffff:192.168.112.2"):
            self.assertFalse(allowed_by_plan(addr,deny),addr)
    def test_restricted_exact_host(self):
        deny=plan("RESTRICTED_INTERNET",T,[EXTRA,"2001:db8::1"],[])
        self.assertTrue(allowed_by_plan(EXTRA,deny))
        self.assertTrue(allowed_by_plan("2001:db8::1",deny))
        self.assertFalse(allowed_by_plan("2001:db8::2",deny))
        self.assertFalse(allowed_by_plan("192.168.112.11",deny))
    def test_open_private_and_global_onlink(self):
        deny=plan("OPEN_INTERNET",T,["192.168.0.1"],["203.0.113.0/24","2001:db8:abc::/64"])
        for addr in ("192.168.0.1",T,"8.8.8.8","2001:4860:4860::8888"):self.assertTrue(allowed_by_plan(addr,deny))
        for addr in ("10.1.2.3","192.168.0.2","172.31.2.3","203.0.113.22","2001:db8:abc::2","fc00::2","fe80::1","ff02::1"):
            self.assertFalse(allowed_by_plan(addr,deny),addr)
    def test_invalid(self):
        for x in ("example.com","10.0.0.0/8","Any","::","ff02::1","127.0.0.1","::ffff:192.168.1.1"):
            with self.assertRaises(ValueError):trusted_hosts([x])
        for x in ("http://192.168.0.1","https://teacher.test","https://192.168.0.1/path"):
            with self.assertRaises(ValueError):teacher_host(x)
        self.assertEqual(teacher_host("https://192.168.112.1:8000"),T)
        self.assertEqual(teacher_host("https://[2001:db8::1]:8000"),"2001:db8::1")
        with self.assertRaises(ValueError):plan("CLOSED_BOOK",T,[EXTRA],[])
    def test_difference_boundaries(self):
        for teacher in ("1.2.3.4","2001:db8::5","255.255.255.254"):
            deny=plan("CLOSED_BOOK",teacher,[],[])
            self.assertTrue(allowed_by_plan(teacher,deny))
            x=ip_address(teacher)
            for delta in (-1,1):self.assertFalse(allowed_by_plan(str(x+delta),deny))
    def test_monitor(self):self.assertEqual(plan("MONITOR",T,[],[]),[])

class FakeWindows:
    def __init__(self):
        self.rows=[];self.disabled=False;self.fail_effective=False;self.created=0
        self.foreign={"name":"unrelated-rule"}
    def __call__(self,owner,op,**kwargs):
        if op=="inspect":
            return {"persistent":deepcopy(self.rows),"active":[] if self.fail_effective else deepcopy(self.rows),
              "profiles":[{"name":n,"enabled":"False" if self.disabled else "True","local_rules":"NotConfigured"} for n in ("Domain","Private","Public")],
              "services":[{"name":n,"status":"Running"} for n in ("MpsSvc","BFE")]}
        if op=="create":
            self.created+=1
            for r in kwargs["rules"]:self.rows.append({**r,"group":owner,"enabled":"True","action":"Block","profile":"Any","local":["Any"],"protocol":"Any","local_port":["Any"],"remote_port":["Any"],"program":"Any","package":"","service":"Any","iface":["Any"],"iface_type":"Any"})
            return {"ok":True}
        if op=="remove":
            self.rows=[r for r in self.rows if r["name"] not in kwargs["names"]]
            return {"ok":True}
        if op=="probe":
            return {"adapters":[{"index":1,"name":"Ethernet","description":"test","status":"Up"}],
                    "addresses":[{"address":"192.168.112.50","index":1,"prefix":24}],"routes":["192.168.112.0/24"],
                    "dns":[],"tcp_ok":True,"tcp_complete":True,
                    "tcp":[{"local":"192.168.112.50","local_port":53233,"remote":T,"remote_port":8000},
                           {"local":"192.168.112.50","local_port":53234,"remote":"192.168.112.2","remote_port":445}]}
        raise AssertionError(op)

class FirewallTests(TestCase):
    def setUp(self):self.win=FakeWindows();self.fw=Firewall("AEGIS-LAN-v1-"+"1"*32,self.win)
    def test_create_readback_drift_release(self):
        deny=plan("CLOSED_BOOK",T,[],[])
        snap,changed=self.fw.sync(deny);self.assertTrue(changed);self.assertEqual(self.win.created,1)
        self.assertFalse(self.fw.sync(deny)[1]);self.assertEqual(self.win.created,1)
        self.win.rows[0]["enabled"]="False"
        self.assertTrue(self.fw.sync(deny)[1]);self.assertEqual(self.win.created,2)
        self.assertEqual(self.fw.sync([])[0]["active"],[])
        self.assertEqual(self.win.foreign,{"name":"unrelated-rule"})
    def test_failed_readback_not_ack(self):
        self.win.fail_effective=True
        with self.assertRaises(RuntimeError):self.fw.sync(plan("CLOSED_BOOK",T,[],[]))
        self.assertEqual(self.win.rows,[])
    def test_profiles_off_no_change(self):
        self.win.disabled=True
        with self.assertRaises(RuntimeError):self.fw.sync(plan("CLOSED_BOOK",T,[],[]))
        self.assertEqual(self.win.created,0)
    def test_new_policy_before_old_deletion(self):
        self.fw.sync(plan("CLOSED_BOOK",T,[],[]))
        original=deepcopy(self.win.rows)
        self.win.fail_effective=True
        with self.assertRaises(RuntimeError):self.fw.sync(plan("RESTRICTED_INTERNET",T,[EXTRA],[]))
        self.assertEqual(self.win.rows,original)

class LifecycleTests(TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.db=Store(Path(self.tmp.name)/"db")
        self.lan=LanStore(self.db.path);self.dev="PC1";self.exam=self.db.start([self.dev],POLICY)
        self.s=Session(Path(self.tmp.name)/"client",T,self.dev);self.win=FakeWindows();self.fw=Firewall(self.s.owner,self.win)
        self.a=Agent(None,self.s,self.fw)
    def tearDown(self):self.tmp.cleanup()
    def test_end_to_end_and_restart(self):
        cmd=self.s.command(self.lan.command(self.dev));self.assertEqual(cmd["mode"],"CLOSED_BOOK")
        phase,detail,inv=self.a.evaluate(cmd)
        self.assertEqual(phase,"CONFIGURED");self.assertEqual(inv["tcp_denied_count"],1)
        self.assertEqual(inv["service_count"],1);self.assertEqual(inv["teacher"],T)
        data={**{k:cmd[k] for k in ("exam_id","exam_revision","lan_revision")},"phase":phase,"detail":detail,"inventory":inv}
        self.assertEqual(self.lan.report(self.dev,data)["status"],"recorded")
        self.assertEqual(self.lan.snapshot([self.dev])[0][self.dev]["health"],"ACKNOWLEDGED")
        self.s=Session(Path(self.tmp.name)/"client",T,self.dev);self.assertTrue(self.s.active())
        self.a=Agent(None,self.s,self.fw)
        self.assertEqual(self.a.evaluate(self.s.state["command"])[0],"CONFIGURED")
        self.lan.bulk(self.exam,[self.dev],"RESTRICTED_INTERNET",[EXTRA])
        self.assertEqual(self.lan.report(self.dev,data)["status"],"stale")
        cmd=self.s.command(self.lan.command(self.dev));self.assertEqual(self.a.evaluate(cmd)[0],"CONFIGURED")
        self.db.end(self.exam)
        end=self.s.command(self.lan.command(self.dev));phase,detail,inv=self.a.evaluate(end)
        self.assertEqual(phase,"RELEASED");self.assertEqual(self.win.rows,[]);self.assertFalse(self.s.active())
        self.lan.report(self.dev,{**{k:end[k] for k in ("exam_id","exam_revision","lan_revision")},"phase":phase,"detail":detail,"inventory":inv})
        self.assertEqual(self.lan.snapshot([self.dev])[0][self.dev]["phase"],"RELEASED")
        with self.assertRaises(RuntimeError):self.s.command(cmd)
    def test_idle_cannot_release_active(self):
        cmd=self.s.command(self.lan.command(self.dev));self.a.evaluate(cmd)
        with self.assertRaises(RuntimeError):self.s.command(dict(state="IDLE",mode="MONITOR",exam_id=None,exam_revision=0,lan_revision=0,trusted=[]))
        self.assertTrue(self.win.rows)
    def test_bulk_atomic_400(self):
        ids=[f"PC-{i}" for i in range(400)];exam=self.db.start(ids,POLICY)
        self.assertEqual(self.lan.bulk(exam,ids,"OPEN_INTERNET",[])["updated"],400)
        with self.assertRaises(ValueError):self.lan.bulk(exam,[ids[0],self.dev],"MONITOR",[])
        self.assertEqual(self.lan.command(ids[0])["mode"],"OPEN_INTERNET")
        self.assertEqual(self.lan.command(self.dev)["mode"],"CLOSED_BOOK")
    def test_monitor_then_resume(self):
        self.a.evaluate(self.s.command(self.lan.command(self.dev)))
        self.lan.bulk(self.exam,[self.dev],"MONITOR",[])
        self.assertEqual(self.a.evaluate(self.s.command(self.lan.command(self.dev)))[0],"MONITORING")
        self.assertEqual(self.win.rows,[])
        self.lan.bulk(self.exam,[self.dev],"CLOSED_BOOK",[])
        self.assertEqual(self.a.evaluate(self.s.command(self.lan.command(self.dev)))[0],"CONFIGURED")
