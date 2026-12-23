"""Real loopback HTTP, subprocess CLI and independent transaction checks."""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shlex
import sqlite3
import subprocess
import tempfile
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit

COMMAND = shlex.split(os.environ.get("TL_AUTH_COMMAND", "tl-auth"))
RUNTIME = os.environ.get("TL_RUNTIME", "thirsty")
T0 = 1700000000
CLIENT = "fixture-public"
PASSWORDS = {"reader":"reader-fixture-river", "editor":"editor-fixture-dawn"}


class Verify(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.location = Path(self.temp.name)
        self.db = self.location/"auth.sqlite3"
        process = subprocess.run([*COMMAND,"init","--workspace",str(self.location)],
                                 input=json.dumps(PASSWORDS).encode(),capture_output=True,timeout=55)
        self.assertEqual((process.returncode,process.stderr),(0,b""),process.stdout)
        self.web = None
        self.addCleanup(self.stop)
        self.start(T0)

    def start(self, clock, port=0):
        self.web = subprocess.Popen([*COMMAND,"--runtime",RUNTIME,"serve","--workspace",str(self.location),
                                     "--fixture-time",str(clock),"--port",str(port)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        with selectors.DefaultSelector() as ready:
            ready.register(self.web.stdout,selectors.EVENT_READ)
            self.assertTrue(ready.select(35), "fixture server did not become ready")
        endpoints = json.loads(self.web.stdout.readline())
        self.origin,self.callback = endpoints["origin"],endpoints["callback"]
        self.port = urlsplit(self.origin).port
        self.assertEqual(urlsplit(self.origin).hostname,"127.0.0.1")

    def stop(self):
        if self.web is None:
            return
        self.web.terminate()
        try:
            self.web.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            self.web.kill()
            self.web.communicate(timeout=5)
        self.web = None

    def trial(self, method, action, fields=None, extra=None, expected=200):
        connection = http.client.HTTPConnection("127.0.0.1",self.port,timeout=45)
        headers = dict(extra or {})
        body = None
        if fields is not None:
            headers["Content-Type"]="application/x-www-form-urlencoded"
            body = urlencode(fields)
        try:
            connection.request(method,action,body=body,headers=headers)
            response = connection.getresponse()
            raw = response.read()
            self.assertEqual(response.status,expected,raw)
            self.assertEqual(response.getheader("Cache-Control"),"no-store")
            return response, json.loads(raw) if raw else None
        finally:
            connection.close()

    def authorize(self, *, user="editor", scope="read write", changes=None, consent=True,
                  password=None, expected=302):
        verifier = secrets.token_urlsafe(40)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        state = secrets.token_urlsafe(24)
        fields = {"client_id":CLIENT,"redirect_uri":self.callback,"response_type":"code",
                  "state":state,"scope":scope,"code_challenge":challenge,"code_challenge_method":"S256"}
        fields.update(changes or {})
        credential = f'{user}:{password or PASSWORDS[user]}'.encode()
        extra = {"Authorization":"Basic "+base64.b64encode(credential).decode()}
        if consent:
            extra["X-Fixture-Consent"]="yes"
        reply,payload = self.trial("POST","/authorize",fields,extra,expected)
        if expected != 302:
            self.assertIsNone(reply.getheader("Location"))
            return payload
        callback = urlsplit(reply.getheader("Location"))
        self.assertEqual(callback._replace(query="",fragment="").geturl(),self.callback)
        self.assertEqual(callback.fragment,"")
        query = parse_qs(callback.query)
        self.assertEqual(query["state"],[state])
        self.assertEqual(set(query),{"state","code"})
        self.trial("GET",callback.path+"?"+callback.query,expected=204)
        return query["code"][0],verifier

    def exchange(self, code, verifier, *, expected=200, **changes):
        args = {"grant_type":"authorization_code","client_id":CLIENT,"code":code,
                "redirect_uri":self.callback,"code_verifier":verifier}
        args.update(changes)
        return self.trial("POST","/token",args,expected=expected)[1]

    def refresh(self, token, *, expected=200, **changes):
        args={"client_id":CLIENT,"grant_type":"refresh_token","refresh_token":token}
        args.update(changes)
        return self.trial("POST","/token",args,expected=expected)[1]

    def resource(self, token, *, method="GET", expected=200):
        return self.trial(method,"/resource",extra={"Authorization":"Bearer "+token},expected=expected)[1]

    def snapshot(self):
        with sqlite3.connect(self.db) as db:
            counts = [db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                      for table in ("codes","sessions","audit")]
            value = db.execute("SELECT value FROM resource").fetchone()[0]
        return counts+[value]

    def test_callback_exchange_and_scoped_resource(self):
        tokens=self.exchange(*self.authorize())
        self.assertEqual(set(tokens["scope"].split()),{"read","write"})
        self.assertEqual(tokens["token_type"],"Bearer")
        self.assertEqual(self.resource(tokens["access_token"]),{"value":0})
        self.assertEqual(self.resource(tokens["access_token"],method="POST"),{"value":1})
        self.assertEqual(self.snapshot(),[1,1,3,1])

    def test_bad_credentials_consent_and_role_do_not_commit(self):
        self.assertEqual(self.authorize(password="wrong-synthetic-password",expected=401),
                         {"error":"invalid_credentials"})
        self.assertEqual(self.authorize(consent=False,expected=403),{"error":"access_denied"})
        self.assertEqual(self.authorize(user="reader",expected=403),{"error":"access_denied"})
        self.assertEqual(self.snapshot(),[0,0,0,0])
        pair=self.exchange(*self.authorize(user="reader",scope="read"))
        before=self.snapshot()
        self.assertEqual(self.resource(pair["access_token"],method="POST",expected=403),{"error":"access_denied"})
        self.assertEqual(self.snapshot(),before)

    def test_pkce_callback_binding_and_code_replay(self):
        self.assertEqual(self.authorize(changes={"code_challenge_method":"plain"},expected=400),
                         {"error":"invalid_request"})
        self.assertEqual(self.authorize(changes={"redirect_uri":"http://127.0.0.1:1/else"},expected=400),
                         {"error":"invalid_request"})
        code,verifier=self.authorize()
        self.assertEqual(self.exchange(code,secrets.token_urlsafe(40),expected=400),{"error":"invalid_grant"})
        self.assertEqual(self.snapshot(),[1,0,1,0])
        self.exchange(code,verifier)
        before=self.snapshot()
        self.assertEqual(self.exchange(code,verifier,expected=400),{"error":"invalid_grant"})
        self.assertEqual(self.snapshot(),before)

    def test_rotation_deny_replay_and_no_scope_escalation(self):
        first=self.exchange(*self.authorize(user="reader",scope="read"))
        before=self.snapshot()
        self.assertEqual(self.refresh(first["refresh_token"],scope="read write",expected=400),{"error":"invalid_scope"})
        self.assertEqual(self.snapshot(),before)
        second=self.refresh(first["refresh_token"])
        self.assertNotEqual(first["access_token"],second["access_token"])
        self.assertNotEqual(first["refresh_token"],second["refresh_token"])
        self.assertEqual(self.resource(first["access_token"],expected=401),{"error":"invalid_token"})
        self.assertEqual(self.resource(second["access_token"]),{"value":0})
        before=self.snapshot()
        self.assertEqual(self.refresh(first["refresh_token"],expected=400),{"error":"invalid_grant"})
        self.assertEqual(self.snapshot(),before)

    def test_revocation_and_idempotent_unknown_token(self):
        pair=self.exchange(*self.authorize())
        args={"client_id":CLIENT,"token":pair["refresh_token"],"token_type_hint":"refresh_token"}
        self.trial("POST","/revoke",args)
        self.assertEqual(self.resource(pair["access_token"],expected=401),{"error":"invalid_token"})
        self.assertEqual(self.refresh(pair["refresh_token"],expected=400),{"error":"invalid_grant"})
        before=self.snapshot()
        self.trial("POST","/revoke",args)
        self.trial("POST","/revoke",dict(args,token="nonexistent-fixture-token"))
        self.assertEqual(self.snapshot(),before)

    def test_clock_controls_expiration(self):
        port=self.port
        unused=self.authorize()
        first=self.exchange(*self.authorize())
        self.stop()
        self.start(T0+181,port)
        self.assertEqual(self.exchange(*unused,expected=400),{"error":"invalid_grant"})
        self.assertEqual(self.resource(first["access_token"],expected=401),{"error":"invalid_token"})
        second=self.refresh(first["refresh_token"])
        self.stop()
        self.start(T0+1801,port)
        self.assertEqual(self.refresh(second["refresh_token"],expected=400),{"error":"invalid_grant"})

    def test_audit_failure_rolls_back_effect_and_code(self):
        code,verifier=self.authorize()
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TRIGGER break_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'private diagnostic'); END")
        self.assertEqual(self.exchange(code,verifier,expected=503),{"error":"fixture_unavailable"})
        self.assertEqual(self.snapshot(),[1,0,1,0])
        with sqlite3.connect(self.db) as db:
            db.execute("DROP TRIGGER break_audit")
        pair=self.exchange(code,verifier)
        self.assertEqual(self.resource(pair["access_token"]),{"value":0})

    def test_rotation_after_role_change_denied_without_effects(self):
        pair=self.exchange(*self.authorize())
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE accounts SET role='reader' WHERE name='editor'")
        before=self.snapshot()
        self.assertEqual(self.refresh(pair["refresh_token"],expected=403),{"error":"access_denied"})
        self.assertEqual(self.resource(pair["access_token"],method="POST",expected=403),{"error":"access_denied"})
        self.assertEqual(self.snapshot(),before)

    def test_loopback_boundary_no_password_grant(self):
        self.trial("GET","/resource",extra={"Host":"not-loopback"},expected=400)
        self.trial("POST","/authorize",extra={"Origin":"http://127.0.0.1:1"},expected=400)
        self.trial("POST","/token",{"grant_type":"password","client_id":CLIENT},expected=400)
        self.trial("POST","/token",{"grant_type":"client_credentials","client_id":CLIENT},expected=400)
        self.trial("GET","/resource?access_token=not-a-fixture",expected=400)
        self.assertEqual(self.snapshot(),[0,0,0,0])

    def test_password_token_privacy_and_registration(self):
        code,verifier=self.authorize()
        tokens=self.exchange(code,verifier)
        persisted=self.db.read_bytes()
        for value in (code,verifier,tokens["access_token"],tokens["refresh_token"],*PASSWORDS.values()):
            self.assertNotIn(value.encode(),persisted)
        with sqlite3.connect(self.db) as db:
            hashes=[p[0] for p in db.execute("SELECT password FROM accounts")]
        self.assertTrue(all(re.fullmatch(rb"\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}",p) for p in hashes))
        result=subprocess.run([*COMMAND,"contract"],capture_output=True,timeout=10,check=True)
        record=json.loads(result.stdout)
        self.assertEqual(record["schema"],"HAP-1")
        self.assertEqual(len(record["declared_capabilities"]),6)
        self.assertEqual(result.stderr,b"")


if __name__ == "__main__":
    unittest.main(verbosity=2)
