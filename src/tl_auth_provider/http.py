"""Strict IPv4 loopback transport. Never expose these synthetic endpoints."""
from __future__ import annotations

import base64
import binascii
from http.server import BaseHTTPRequestHandler, HTTPServer
import re
import sqlite3
from urllib.parse import parse_qsl, urlsplit

import bcrypt
from oauthlib.oauth2 import OAuth2Error

from .core import (CLIENT, LIMIT, SCOPES, Denial, audit, connection, decode,
                   password_bytes, role_for, wire)
from .oauth import FixtureValidator

AUTH_FIELDS = {"client_id","redirect_uri","response_type","state","scope","code_challenge","code_challenge_method"}
CODE_FIELDS = {"grant_type","client_id","code","redirect_uri","code_verifier"}
REFRESH_FIELDS = {"grant_type","client_id","refresh_token"}
SAFE_ERRORS = {"invalid_client","invalid_grant","invalid_scope","invalid_request","unsupported_grant_type",
               "access_denied","unauthorized_client","unsupported_response_type","unsupported_token_type"}
PKCE = re.compile(r"[A-Za-z0-9._~-]{43,128}\Z")
CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}\Z")
STATE = re.compile(r"[A-Za-z0-9_-]{16,128}\Z")


def params(body):
    try:
        values = parse_qsl(body, keep_blank_values=True, strict_parsing=True, max_num_fields=12,
                           encoding="utf-8", errors="strict")
        result = dict(values)
        if len(result) != len(values) or any(not key or not value for key,value in values):
            raise ValueError
        return result
    except (ValueError, UnicodeError):
        raise Denial("invalid_request",400) from None


def checked_credentials(db, value):
    try:
        kind, encoded = value.split(" ", 1)
        if kind != "Basic" or not 1 <= len(encoded) <= 160:
            raise ValueError
        name, plain = base64.b64decode(encoded,validate=True).decode("utf-8").split(":",1)
        secret = password_bytes(plain)
    except (ValueError, UnicodeError, binascii.Error):
        raise Denial("invalid_credentials",401) from None
    account = db.execute("SELECT name,role,password FROM accounts WHERE name=?", (name,)).fetchone()
    reference = account or db.execute("SELECT name,role,password FROM accounts WHERE name='reader'").fetchone()
    matched = bool(reference) and bcrypt.checkpw(secret, reference["password"])
    if account is None or not matched:
        raise Denial("invalid_credentials",401)
    return account["name"]


def check_code(body, callback):
    args = params(body)
    if (args.keys() != AUTH_FIELDS or args["client_id"] != CLIENT
            or args["response_type"] != "code" or args["redirect_uri"] != callback
            or args["code_challenge_method"] != "S256" or not CHALLENGE.fullmatch(args["code_challenge"])
            or not STATE.fullmatch(args["state"])):
        raise Denial("invalid_request",400)
    declared = args["scope"].split()
    if not declared or len(set(declared)) != len(declared) or not set(declared) <= SCOPES:
        raise Denial("invalid_scope",400)
    return declared


def checked_grant(body, callback):
    args = params(body)
    if args.get("grant_type") == "authorization_code":
        if (args.keys() != CODE_FIELDS or args["redirect_uri"] != callback
                or not PKCE.fullmatch(args["code_verifier"]) or len(args["code"]) > 128):
            raise Denial("invalid_request",400)
    elif args.get("grant_type") == "refresh_token":
        if (args.keys() not in (REFRESH_FIELDS, REFRESH_FIELDS | {"scope"}) or len(args["refresh_token"]) > 128):
            raise Denial("invalid_request",400)
    else:
        raise Denial("unsupported_grant_type",400)


def checked_revoke(body):
    args = params(body)
    if (args.keys() not in ({"client_id","token"}, {"client_id","token","token_type_hint"})
            or len(args["token"]) > 128):
        raise Denial("invalid_request",400)


class Loopback(HTTPServer):
    allow_reuse_address = True

    def __init__(self, workspace, gate, port, clock):
        super().__init__(("127.0.0.1", port), Handler)
        self.workspace, self.gate, self.clock = workspace, gate, clock
        self.hostname = f"127.0.0.1:{self.server_port}"
        self.origin = f"http://{self.hostname}"
        self.callback = self.origin + "/callback"

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(4)
        return sock, addr

    def handle_error(self, request, client_address):
        # No client request, credentials, token, counter value or internal stack is logged.
        return


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):
        return

    def one(self, name, default=""):
        values = self.headers.get_all(name, [])
        if len(values) > 1:
            raise Denial("invalid_request",400)
        return values[0] if values else default

    def send(self, status, payload=b"", headers=None):
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(payload)))
        self.send_header("Cache-Control","no-store")
        self.send_header("Pragma","no-cache")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Connection","close")
        for name,value in (headers or {}).items():
            self.send_header(name,value)
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def body(self):
        length = self.one("Content-Length")
        if not length.isascii() or not length.isdecimal() or len(length)>5:
            raise Denial("invalid_request",400)
        n = int(length)
        if n > LIMIT:
            raise Denial("input_limit",413)
        if self.one("Content-Type") != "application/x-www-form-urlencoded":
            raise Denial("unsupported_content_type",415)
        raw = self.rfile.read(n)
        if len(raw) != n:
            raise Denial("invalid_request",400)
        return raw.decode("ascii")

    def do_GET(self):
        self.handle_fixture("GET")

    def do_POST(self):
        self.handle_fixture("POST")

    def handle_fixture(self, method):
        self.close_connection = True
        try:
            host = self.one("Host")
            origin = self.one("Origin")
            if (host != self.server.hostname or (origin and origin != self.server.origin)
                    or self.one("Transfer-Encoding") or self.client_address[0] != "127.0.0.1"):
                raise Denial("invalid_request",400)
            if len(self.path) > LIMIT:
                raise Denial("input_limit",413)
            uri = urlsplit(self.path)
            if uri.scheme or uri.netloc or uri.fragment or not self.path.startswith("/"):
                raise Denial("invalid_request",400)
            if uri.path == "/callback" and method == "GET":
                fields = params(uri.query)
                if (fields.keys() != {"state","code"} or not STATE.fullmatch(fields["state"])
                        or len(fields["code"]) > 128):
                    raise Denial("invalid_request",400)
                self.send(204)
                return
            if uri.query or self.path != uri.path:
                raise Denial("invalid_request",400)
            routes = {("/authorize","POST"),("/token","POST"),("/revoke","POST"),
                      ("/resource","GET"),("/resource","POST")}
            if (uri.path,method) not in routes:
                raise Denial("not_found",404)
            body = self.body() if method == "POST" and uri.path != "/resource" else ""
            if not body and self.one("Content-Length","0") != "0":
                raise Denial("invalid_request",400)
            status,payload,headers = self.dispatch(uri.path,method,body)
            self.send(status,payload,headers)
        except Denial as err:
            self.send(err.status,wire({"error":err.code}))
        except OAuth2Error as err:
            code = err.error if err.error in SAFE_ERRORS else "invalid_request"
            self.send(401 if err.status_code == 401 else 400,wire({"error":code}))
        except (ValueError, UnicodeError):
            self.send(400,wire({"error":"invalid_request"}))
        except (OSError, sqlite3.Error, RuntimeError):
            try:
                self.send(503,wire({"error":"fixture_unavailable"}))
            except OSError:
                pass

    def dispatch(self, path, method, body):
        db = connection(self.server.workspace)
        now = int(self.server.clock())
        their_callback = self.server.callback
        oauth = FixtureValidator(db,their_callback,now,self.server.gate).server()
        endpoint = self.server.origin+path
        try:
            db.execute("BEGIN IMMEDIATE" if method == "POST" else "BEGIN")
            headers = {"Content-Type":"application/x-www-form-urlencoded"}
            if path == "/authorize":
                scopes = check_code(body,their_callback)
                owner = checked_credentials(db,self.one("Authorization"))
                granted = self.one("X-Fixture-Consent") == "yes"
                reply, _, status = oauth.create_authorization_response(
                    endpoint, http_method=method, body=body, headers=headers, scopes=scopes,
                    credentials={"user":owner,"fixture_consent":granted})
                redirect = reply.get("Location","")
                parts = urlsplit(redirect)
                callback = parts._replace(query="",fragment="").geturl()
                if status != 302 or callback != their_callback or parts.fragment:
                    raise Denial("invalid_request",400)
                fields = params(parts.query)
                if fields.keys() != {"code","state"} or fields["state"] != params(body)["state"]:
                    raise Denial("invalid_request",400)
                db.commit()
                return 302,b"",{"Location":redirect}
            if path in {"/token","/revoke"}:
                if self.one("Authorization"):
                    raise Denial("invalid_client",401)
                if path == "/token":
                    checked_grant(body,their_callback)
                    _,payload,status = oauth.create_token_response(endpoint,http_method=method,body=body,headers=headers)
                else:
                    checked_revoke(body)
                    _,payload,status = oauth.create_revocation_response(endpoint,http_method=method,body=body,headers=headers)
                if status != 200:
                    parsed = decode(payload.encode())
                    code = parsed.get("error")
                    return status,wire({"error":code if code in SAFE_ERRORS else "invalid_request"}),{}
                db.commit()
                return status,payload.encode() if payload else b"",{}
            auth = self.one("Authorization")
            if not auth.startswith("Bearer ") or not 7 < len(auth) <= 145:
                raise Denial("invalid_token",401)
            valid, oauth_request = oauth.verify_request(endpoint,http_method=method,headers={"Authorization":auth},scopes=[])
            if not valid:
                raise Denial("invalid_token",401)
            role = role_for(db,oauth_request.user)
            write = method == "POST"
            self.server.gate.require("resource-write" if write else "resource-read",role,oauth_request.scopes)
            if write:
                db.execute("UPDATE resource SET value=value+1")
                audit(db,"resource-write",role)
            value = db.execute("SELECT value FROM resource").fetchone()["value"]
            db.commit()
            return 200,wire({"value":value}),{}
        finally:
            db.close()
