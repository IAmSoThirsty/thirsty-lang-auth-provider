"""OAuthLib 4.0.1 integration for one strictly local public client."""
from types import SimpleNamespace

from oauthlib.oauth2 import RequestValidator, WebApplicationServer

from .core import ACCESS_TTL, CLIENT, CODE_TTL, SCOPES, SESSION_TTL, audit, digest, role_for


class FixtureValidator(RequestValidator):
    def __init__(self, db, callback, now, gate):
        self.db, self.callback, self.now, self.gate = db, callback, int(now), gate

    def client_authentication_required(self, request, *args, **kwargs):
        return False

    def authenticate_client(self, request, *args, **kwargs):
        return False

    def authenticate_client_id(self, client_id, request, *args, **kwargs):
        return self.validate_client_id(client_id, request)

    def validate_client_id(self, client_id, request, *args, **kwargs):
        if client_id != CLIENT:
            return False
        request.client = SimpleNamespace(client_id=CLIENT)
        return True

    def validate_redirect_uri(self, client_id, redirect_uri, request, *args, **kwargs):
        return client_id == CLIENT and redirect_uri == self.callback

    def get_default_redirect_uri(self, client_id, request, *args, **kwargs):
        return None  # required explicitly by the local profile

    def validate_response_type(self, client_id, response_type, client, request, *args, **kwargs):
        return client_id == CLIENT and response_type == "code"

    def validate_grant_type(self, client_id, grant_type, client, request, *args, **kwargs):
        return client_id == CLIENT and grant_type in {"authorization_code","refresh_token"}

    def validate_scopes(self, client_id, scopes, client, request, *args, **kwargs):
        return client_id == CLIENT and bool(scopes) and set(scopes) <= SCOPES

    def get_default_scopes(self, client_id, request, *args, **kwargs):
        return ["read"]

    def is_pkce_required(self, client_id, request, *args, **kwargs):
        return True

    def save_authorization_code(self, client_id, code, request, *args, **kwargs):
        role = role_for(self.db, request.user)
        self.gate.require("authorize", role, request.scopes, consent=request.fixture_consent)
        self.db.execute("INSERT INTO codes(digest,client,owner,redirect,scopes,challenge,expires) VALUES(?,?,?,?,?,?,?)",
                        (digest(code["code"]), client_id, request.user, request.redirect_uri,
                         " ".join(request.scopes), request.code_challenge, self.now + CODE_TTL))
        audit(self.db,"authorize",role)

    def code(self, value, client):
        return self.db.execute("SELECT * FROM codes WHERE digest=? AND client=? AND consumed=0 AND expires>?",
                               (digest(value),client,self.now)).fetchone()

    def validate_code(self, client_id, code, client, request, *args, **kwargs):
        row = self.code(code,client_id)
        if row is None:
            return False
        request.user = row["owner"]
        request.scopes = row["scopes"].split()
        request.fixture_family = row["digest"]
        request.fixture_deadline = self.now + SESSION_TTL
        return True

    def get_code_challenge(self, code, request):
        return self.code(code,request.client_id)["challenge"]

    def get_code_challenge_method(self, code, request):
        return "S256"

    def confirm_redirect_uri(self, client_id, code, redirect_uri, client, request, *args, **kwargs):
        row = self.code(code,client_id)
        return row is not None and row["redirect"] == redirect_uri == self.callback

    def invalidate_authorization_code(self, client_id, code, request, *args, **kwargs):
        result = self.db.execute("UPDATE codes SET consumed=1 WHERE digest=? AND client=? AND consumed=0",
                                 (digest(code),client_id))
        if result.rowcount != 1:
            raise RuntimeError("code state changed")

    def refresh_row(self, value, client):
        return self.db.execute("SELECT * FROM sessions WHERE refresh_digest=? AND client=? AND active=1 AND deadline>?",
                               (digest(value),client,self.now)).fetchone()

    def validate_refresh_token(self, refresh_token, client, request, *args, **kwargs):
        row = self.refresh_row(refresh_token,client.client_id)
        if row is None:
            return False
        request.user = row["owner"]
        request.fixture_family = row["family"]
        request.fixture_deadline = row["deadline"]
        return True

    def get_original_scopes(self, refresh_token, request, *args, **kwargs):
        return self.refresh_row(refresh_token,request.client.client_id)["scopes"].split()

    def is_within_original_scope(self, request_scopes, refresh_token, request, *args, **kwargs):
        return set(request_scopes) <= set(self.get_original_scopes(refresh_token,request))

    def rotate_refresh_token(self, request):
        return True

    def save_bearer_token(self, token, request, *args, **kwargs):
        role = role_for(self.db, request.user)
        event = "refresh" if request.grant_type == "refresh_token" else "exchange"
        self.gate.require(event,role,request.scopes)
        if event == "refresh":
            touched = self.db.execute("UPDATE sessions SET active=0 WHERE refresh_digest=? AND client=? AND active=1",
                                      (digest(request.refresh_token),request.client.client_id))
            if touched.rowcount != 1:
                raise RuntimeError("refresh state changed")
        self.db.execute("INSERT INTO sessions(access_digest,refresh_digest,family,client,owner,scopes,access_expiry,deadline) "
                        "VALUES(?,?,?,?,?,?,?,?)", (digest(token["access_token"]),digest(token["refresh_token"]),
                            request.fixture_family,request.client.client_id,request.user," ".join(request.scopes),
                            self.now + token["expires_in"],request.fixture_deadline))
        audit(self.db,event,role)

    def validate_bearer_token(self, token, scopes, request):
        if not token:
            return False
        row = self.db.execute("SELECT * FROM sessions WHERE access_digest=? AND active=1 AND access_expiry>? AND deadline>?",
                              (digest(token),self.now,self.now)).fetchone()
        if row is None or not set(scopes or []) <= set(row["scopes"].split()):
            return False
        request.user,request.scopes = row["owner"],row["scopes"].split()
        return True

    def revoke_token(self, token, token_type_hint, request, *args, **kwargs):
        row = self.db.execute("SELECT * FROM sessions WHERE (access_digest=? OR refresh_digest=?) AND client=? AND active=1",
                              (digest(token),digest(token),request.client.client_id)).fetchone()
        if row is None:
            return
        role = role_for(self.db,row["owner"])
        self.gate.require("revoke",role,row["scopes"].split())
        self.db.execute("UPDATE sessions SET active=0 WHERE family=? AND client=? AND active=1",
                        (row["family"],request.client.client_id))
        audit(self.db,"revoke",role)

    def server(self):
        return WebApplicationServer(self, token_expires_in=lambda r: min(ACCESS_TTL,r.fixture_deadline-self.now))
