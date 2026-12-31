import json
import tempfile
import unittest
from pathlib import Path
from aegis_integrated.launch import resolve_student,teacher_bind,check_route
from aegis_lan.policy import plan,allowed_by_plan
from aegis_usb_v2.transport import route_ip,server_parts

class EndpointTests(unittest.TestCase):
    def test_defaults_are_stable_and_old_identity_is_preserved(self):
        self.assertEqual(teacher_bind(None),"127.0.0.1")
        self.assertEqual(resolve_student(None,None,None,8000),("https://192.168.112.1:8000","127.0.0.1"))
        self.assertEqual(resolve_student(None,None,None,8443),("https://192.168.112.1:8443","127.0.0.1"))

    def test_legacy_and_explicit_remote_routes(self):
        self.assertEqual(teacher_bind("0.0.0.0"),"0.0.0.0")
        self.assertEqual(resolve_student("192.168.112.1",None,None,8000),("https://192.168.112.1:8000","192.168.112.1"))
        self.assertEqual(resolve_student(None,"https://192.168.112.1:8000",None,8000),("https://192.168.112.1:8000","192.168.112.1"))
        self.assertEqual(resolve_student(None,"https://192.168.112.1:8000","192.168.137.1",8000),("https://192.168.112.1:8000","192.168.137.1"))
        self.assertEqual(resolve_student(None,"https://teacher.example.test:8000","10.0.0.3",8000),("https://teacher.example.test:8000","10.0.0.3"))

    def test_invalid_routes_and_identities(self):
        for value in ("","*","0.0.0.0","::","224.0.0.1","255.255.255.255","fe80::1","::ffff:127.0.0.1","127.0.0.1/32"):
            with self.subTest(value=value),self.assertRaises(ValueError):route_ip(value)
        for value in ("http://192.168.112.1","https://user@192.168.112.1","https://192.168.112.1/path","https://192.168.112.1?x=1","https://192.168.112.1:0"):
            with self.subTest(value=value),self.assertRaises(ValueError):server_parts(value)

    def test_route_not_changed_while_release_pending(self):
        with tempfile.TemporaryDirectory() as root:
            home=Path(root);path=home/"lan-v1-client"/"session.json";path.parent.mkdir()
            for phase in ("active","releasing","emergency_released"):
                path.write_text(json.dumps({"device":"PC1","teacher":"192.168.112.1","phase":phase}))
                with self.assertRaises(RuntimeError):check_route(home,"127.0.0.1","PC1")
                check_route(home,"192.168.112.1","PC1")
            path.write_text(json.dumps({"device":"PC1","teacher":"192.168.112.1","phase":"released"}))
            check_route(home,"127.0.0.1","PC1")
            with self.assertRaises(RuntimeError):check_route(home,"127.0.0.1","OTHER")

    def test_closed_book_exempts_route_not_certificate_identity(self):
        ranges=plan("CLOSED_BOOK","127.0.0.1",[],[])
        self.assertTrue(allowed_by_plan("127.0.0.1",ranges))
        self.assertFalse(allowed_by_plan("192.168.112.1",ranges))
        self.assertFalse(allowed_by_plan("192.168.137.1",ranges))
        self.assertFalse(allowed_by_plan("8.8.8.8",ranges))

if __name__=="__main__":unittest.main()
