import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.request
import urllib.error
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app.main as main
from app.store import Store

TOKEN = "test-token"


def request(method, url, token=None, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, resp.headers.get_content_type(), resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get_content_type(), exc.read().decode()


class UiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        main.TOKEN = TOKEN
        main.store = Store(os.path.join(cls.tmp.name, "seeds.json"))
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), main.Handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.tmp.cleanup()

    def test_ui_page_is_served_without_token(self):
        status, ctype, body = request("GET", self.base + "/")
        self.assertEqual(status, 200)
        self.assertEqual(ctype, "text/html")
        self.assertIn("TOTP codes", body)
        self.assertIn('id="add"', body)

    def test_ui_alias(self):
        status, _, _ = request("GET", self.base + "/ui")
        self.assertEqual(status, 200)

    def test_api_still_needs_token(self):
        status, _, _ = request("GET", self.base + "/accounts")
        self.assertEqual(status, 401)

    def test_seedless_entry_then_set_seed(self):
        status, _, body = request("POST", self.base + "/accounts", TOKEN,
                                  {"name": "later"})
        self.assertEqual(status, 201)
        self.assertFalse(json.loads(body)["seed_set"])
        status, _, body = request("GET", self.base + "/codes/later", TOKEN)
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertIsNone(data["code"])
        self.assertFalse(data["seed_set"])
        status, _, body = request("POST", self.base + "/accounts", TOKEN,
                                  {"name": "later", "seed": "JBSWY3DPEHPK3PXP"})
        self.assertEqual(status, 201)
        self.assertTrue(json.loads(body)["seed_set"])
        status, _, body = request("GET", self.base + "/codes/later", TOKEN)
        data = json.loads(body)
        self.assertEqual(len(data["code"]), 6)
        self.assertTrue(data["seed_set"])

    def test_name_only_create_without_token(self):
        status, _, body = request("POST", self.base + "/accounts", None,
                                  {"name": "openentry"})
        self.assertEqual(status, 201)
        data = json.loads(body)
        self.assertTrue(data["created"])
        self.assertFalse(data["seed_set"])
        status, _, body = request("GET", self.base + "/codes/openentry", TOKEN)
        self.assertEqual(status, 200)
        self.assertIsNone(json.loads(body)["code"])

    def test_name_only_create_never_touches_existing(self):
        status, _, _ = request("POST", self.base + "/accounts", TOKEN,
                               {"name": "keepseed", "seed": "JBSWY3DPEHPK3PXP"})
        self.assertEqual(status, 201)
        status, _, body = request("POST", self.base + "/accounts", None,
                                  {"name": "keepseed"})
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertFalse(data["created"])
        self.assertTrue(data["seed_set"])
        status, _, body = request("GET", self.base + "/codes/keepseed", TOKEN)
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(body)["code"]), 6)

    def test_unauthenticated_seed_is_rejected(self):
        status, _, _ = request("POST", self.base + "/accounts", None,
                               {"name": "sneak", "seed": "JBSWY3DPEHPK3PXP"})
        self.assertEqual(status, 401)
        status, _, body = request("GET", self.base + "/accounts", TOKEN)
        self.assertNotIn("sneak", json.loads(body)["accounts"])

    def test_unauthenticated_extra_fields_are_rejected(self):
        status, _, _ = request("POST", self.base + "/accounts", None,
                               {"name": "sneak2", "digits": 8})
        self.assertEqual(status, 401)
        status, _, _ = request("POST", self.base + "/accounts", None,
                               {"name": "sneak3", "seed": None})
        self.assertEqual(status, 401)

    def test_otpauth_uri_flow(self):
        uri = ("otpauth://totp/Issuer:demo"
               "?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA256")
        status, _, body = request("POST", self.base + "/accounts", TOKEN,
                                  {"name": "fromuri", "seed": uri})
        self.assertEqual(status, 201)
        saved = json.loads(body)
        self.assertTrue(saved["seed_set"])
        self.assertEqual(saved["digits"], 8)
        self.assertEqual(saved["period"], 60)
        self.assertEqual(saved["algorithm"], "SHA256")
        status, _, body = request("GET", self.base + "/codes/fromuri", TOKEN)
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(body)["code"]), 8)

    def test_otpauth_without_secret_is_400(self):
        status, _, _ = request("POST", self.base + "/accounts", TOKEN,
                               {"name": "bad", "seed": "otpauth://totp/x?digits=6"})
        self.assertEqual(status, 400)

    def test_add_and_read_code_flow(self):
        status, _, _ = request("POST", self.base + "/accounts", TOKEN,
                               {"name": "demo", "seed": "JBSWY3DPEHPK3PXP"})
        self.assertEqual(status, 201)
        status, _, body = request("GET", self.base + "/codes/demo", TOKEN)
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(body)["code"]), 6)
        # The seed itself is never returned by the API.
        self.assertNotIn("JBSWY3DPEHPK3PXP", body)


if __name__ == "__main__":
    unittest.main()
