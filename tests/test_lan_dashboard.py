import json
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from http.server import ThreadingHTTPServer
from aegis_usb_v2.dashboard import Dashboard,make_handler

class DashboardTests(unittest.TestCase):
    def test_dashboard_commands_gated_and_token(self):
        with tempfile.TemporaryDirectory() as t:
            folder=Path(t);d=Dashboard(folder)
            with sqlite3.connect(folder/"devices.db") as db:
                db.executescript("CREATE TABLE devices(device_id TEXT,status TEXT); INSERT INTO devices VALUES('PC1','authorized');")
            with sqlite3.connect(folder/"policies.db") as db:
                db.executescript("CREATE TABLE subjects(id INTEGER,department TEXT,subject TEXT); CREATE TABLE permissions(subject_id INTEGER,peripheral TEXT); INSERT INTO subjects VALUES(1,'CSE','Lab');")
            data={"profile_id":1,"mode":"closed-book","devices":["PC1"]}
            with self.assertRaises(ValueError):d.start(data)
            d.integrated.report("PC1",dict(exam_id=None,exam_revision=0,bt_revision=0,phase="IDLE",detail="ready",inventory={}))
            d.lan.report("PC1",dict(exam_id=None,exam_revision=0,lan_revision=0,phase="IDLE",detail="ready",inventory={"firewall_ready":True}))
            exam=d.start(data)["exam_id"]
            self.assertEqual(d.state()["devices"][0]["lan"]["mode"],"CLOSED_BOOK")
            action={"exam_id":exam,"devices":["PC1"],"mode":"MONITOR","trusted":[],"confirmed":True}
            s=ThreadingHTTPServer(("127.0.0.1",0),None)
            host="127.0.0.1:"+str(s.server_address[1]);s.RequestHandlerClass=make_handler(d,host,"TEST",b"test")
            thread=threading.Thread(target=s.serve_forever,daemon=True);thread.start()
            try:
                url="http://"+host
                def post(headers):
                    return urllib.request.urlopen(urllib.request.Request(url+"/api/lan",data=json.dumps(action).encode(),headers=headers),timeout=3)
                with self.assertRaises(urllib.error.HTTPError) as ctx:post({})
                self.assertEqual(ctx.exception.code,403)
                with self.assertRaises(urllib.error.HTTPError) as ctx:post({"X-Aegis-Token":"TEST","Origin":"http://other"})
                self.assertEqual(ctx.exception.code,403)
                with post({"X-Aegis-Token":"TEST","Origin":url}) as response:self.assertEqual(json.load(response)["updated"],1)
                self.assertEqual(d.lan.command("PC1")["mode"],"MONITOR")
            finally:s.shutdown();s.server_close();thread.join()
