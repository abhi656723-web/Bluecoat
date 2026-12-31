"""Optional loopback mTLS test with disposable certificates and fake registry."""
import hashlib
import json
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from aegis_usb_v2.server import make_handler
from aegis_usb_v2.store import Store
from aegis_usb_v2.agent import Client

@unittest.skipUnless(shutil.which("openssl"), "OpenSSL CLI not installed")
class LanTLSIntegration(unittest.TestCase):
    def test_lan_routes_and_revocation(self):
        with tempfile.TemporaryDirectory() as temp:
            folder=Path(temp)
            def run(*args):
                subprocess.run(["openssl",*args],cwd=folder,check=True,capture_output=True)
            run("req","-x509","-newkey","rsa:2048","-nodes","-keyout","ca.key","-out","ca.crt",
                "-days","2","-subj","/CN=Temporary-USB-Test-CA","-addext","basicConstraints=critical,CA:TRUE",
                "-addext","keyUsage=critical,keyCertSign,cRLSign")
            for who,ext in [
                ("server","extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n"),
                ("device","extendedKeyUsage=clientAuth\n")]:
                run("req","-new","-newkey","rsa:2048","-nodes","-keyout",who+".key","-out",who+".csr",
                    "-subj","/CN="+who)
                (folder/(who+".ext")).write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"+ext)
                run("x509","-req","-in",who+".csr","-CA","ca.crt","-CAkey","ca.key","-CAcreateserial",
                    "-out",who+".crt","-days","1","-extfile",who+".ext")
            der=ssl.PEM_cert_to_DER_cert((folder/"device.crt").read_text())
            fingerprint=hashlib.sha256(der).hexdigest()
            allowed={fingerprint:"PC1"}
            store=Store(folder/"test.db")
            server=ThreadingHTTPServer(("127.0.0.1",0),make_handler(store,allowed.get))
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(folder/"server.crt"),str(folder/"server.key"))
            ctx.load_verify_locations(str(folder/"ca.crt"))
            ctx.verify_mode=ssl.CERT_REQUIRED
            server.socket=ctx.wrap_socket(server.socket,server_side=True)
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            try:
                url=f"https://127.0.0.1:{server.server_address[1]}"
                client=Client(url,folder,"PC1")
                self.assertEqual(client.post("/connect",{})["status"],"authenticated")
                self.assertEqual(client.post("/usb/v2/policy",{})["state"],"IDLE")
                session=store.start(["PC1"],{"department":"CSE","subject":"Demo","exam_mode":"closed-book",
                         "unauthorized_storage":"blocked","approved_equipment_only":[],
                         "default_external_peripheral_policy":"deny"})
                command=client.post("/usb/v2/policy",{})
                self.assertEqual(command["exam_id"],session)
                self.assertEqual(client.post("/usb/v2/report",{"exam_id":session,"revision":command["revision"],
                       "phase":"CONFIGURED_UNVERIFIED","detail":"test"})["status"],"recorded")
                cmd=client.post("/lan/v1/policy",{})
                self.assertEqual(cmd["mode"],"CLOSED_BOOK")
                result=client.post("/lan/v1/report",{**{k:cmd[k] for k in ("exam_id","exam_revision","lan_revision")},"phase":"CONFIGURED","detail":"mock firewall readback","inventory":{"firewall_ready":True}})
                self.assertEqual(result["status"],"recorded")
                from aegis_lan.store import LanStore
                lan=LanStore(store.path)
                self.assertEqual(lan.snapshot(["PC1"])[0]["PC1"]["phase"],"CONFIGURED")
                lan.bulk(session,["PC1"],"RESTRICTED_INTERNET",["192.168.112.8"])
                self.assertEqual(client.post("/lan/v1/policy",{})["trusted"],["192.168.112.8"])
                no_cert=ssl.create_default_context(cafile=str(folder/"ca.crt"))
                with self.assertRaises((urllib.error.URLError,OSError,ssl.SSLError)):
                    urllib.request.urlopen(urllib.request.Request(url+"/connect",data=b"{}"),context=no_cert,timeout=3)
                allowed.clear()
                with self.assertRaises(urllib.error.HTTPError) as denied:
                    client.post("/lan/v1/policy",{})
                self.assertEqual(denied.exception.code,403)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)

if __name__=="__main__":
    unittest.main()
