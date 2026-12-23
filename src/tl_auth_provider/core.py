"""Trusted SQLite fixture storage and bounded Thirsty-Lang gate."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess

import bcrypt

BASE = Path(__file__).resolve().parent
PROGRAM = BASE / "access.thirsty"
POLICY = BASE / "access.tarl"
CLIENT = "fixture-public"
SCOPES = {"read", "write"}
CODE_TTL = 120
ACCESS_TTL = 180
SESSION_TTL = 1800
LIMIT = 4096
DDL = """
CREATE TABLE accounts(name TEXT PRIMARY KEY, role TEXT NOT NULL, password BLOB NOT NULL);
CREATE TABLE codes(
 digest TEXT PRIMARY KEY, client TEXT NOT NULL, owner TEXT NOT NULL,
 redirect TEXT NOT NULL, scopes TEXT NOT NULL, challenge TEXT NOT NULL,
 expires INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE sessions(
 access_digest TEXT PRIMARY KEY, refresh_digest TEXT UNIQUE NOT NULL, family TEXT NOT NULL,
 client TEXT NOT NULL, owner TEXT NOT NULL, scopes TEXT NOT NULL,
 access_expiry INTEGER NOT NULL, deadline INTEGER NOT NULL,
 active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE resource(value INTEGER NOT NULL);
INSERT INTO resource VALUES(0);
CREATE TABLE audit(sequence INTEGER PRIMARY KEY, event TEXT NOT NULL, role TEXT NOT NULL);
PRAGMA user_version = 1;
"""


class Denial(Exception):
    def __init__(self, code, status=403):
        super().__init__(code)
        self.code = code
        self.status = status


def wire(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate")
            result[key] = value
        return result

    def nonfinite(_):
        raise ValueError("nonfinite")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=nonfinite)


def digest(value):
    if not isinstance(value, bytes):
        value = value.encode()
    return hashlib.sha256(value).hexdigest()


def checked_directory(path):
    folder = Path(path).absolute()
    if not folder.is_dir() or folder.resolve() != folder:
        raise Denial("unsafe_workspace", 400)
    prop = folder.stat()
    if prop.st_uid != os.geteuid() or stat.S_IMODE(prop.st_mode) & 0o077:
        raise Denial("unsafe_workspace", 400)
    for suffix in ("", "-journal", "-wal", "-shm"):
        target = folder / ("auth.sqlite3" + suffix)
        try:
            prop = target.lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(prop.st_mode) or prop.st_uid != os.geteuid()
                or prop.st_nlink != 1 or stat.S_IMODE(prop.st_mode) & 0o077):
            raise Denial("unsafe_workspace", 400)
    return folder


def password_bytes(value):
    if type(value) is not str:
        raise ValueError
    raw = value.encode("utf-8")
    if not 12 <= len(raw) <= 72 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError
    return raw


def init(workspace, values):
    if type(values) is not dict or values.keys() != {"reader", "editor"}:
        raise Denial("invalid_bootstrap", 400)
    try:
        passwords = {role: password_bytes(value) for role, value in values.items()}
    except (ValueError, UnicodeError):
        raise Denial("invalid_bootstrap", 400) from None
    if passwords["reader"] == passwords["editor"]:
        raise Denial("invalid_bootstrap", 400)
    db_path = checked_directory(workspace) / "auth.sqlite3"
    try:
        fd = os.open(db_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise Denial("workspace_exists", 400) from None
    os.close(fd)
    db = sqlite3.connect(db_path)
    try:
        db.executescript("BEGIN IMMEDIATE;\n" + DDL)
        for role, plain in passwords.items():
            db.execute("INSERT INTO accounts VALUES(?,?,?)", (role, role, bcrypt.hashpw(plain, bcrypt.gensalt())))
        db.commit()
    finally:
        db.close()


def connection(workspace):
    file = checked_directory(workspace) / "auth.sqlite3"
    if not file.is_file():
        raise Denial("workspace_missing", 400)
    db = sqlite3.connect(file.as_uri() + "?mode=rw", uri=True, timeout=2)
    db.row_factory = sqlite3.Row
    if db.execute("PRAGMA user_version").fetchone()[0] != 1:
        db.close()
        raise Denial("workspace_version", 400)
    return db


def role_for(db, owner):
    row = db.execute("SELECT role FROM accounts WHERE name=?", (owner,)).fetchone()
    return row["role"] if row else None


def audit(db, event, role):
    db.execute("INSERT INTO audit(event,role) VALUES(?,?)", (event, role))


class Gate:
    def __init__(self, runtime):
        path = shutil.which(runtime)
        if not path:
            raise Denial("runtime_unavailable", 503)
        self.exe = str(Path(path).resolve())
        output = self.run(["--version"], b"")
        if output.strip() != b"Thirsty-Lang 0.9.25":
            raise Denial("runtime_unavailable", 503)

    def run(self, args, data):
        try:
            p = subprocess.run([self.exe,*args], input=data, capture_output=True, timeout=20,
                               env={"PATH":os.defpath,"LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"})
            if p.returncode or p.stderr:
                raise Denial("runtime_unavailable", 503)
            return p.stdout
        except (OSError, subprocess.TimeoutExpired):
            raise Denial("runtime_unavailable", 503) from None

    def require(self, action, role, scopes, *, consent=False):
        data = wire({"role":role if role in {"reader","editor"} else "", "action":action,
                     "verified":role is not None, "consent":consent,
                     "read_scope":"read" in scopes, "write_scope":"write" in scopes})
        output = self.run(["run","--policy",str(POLICY),"--authority","loopback-fixture",
                           "--max-stdin-bytes","1024","--max-stdout-bytes","256","--max-steps","5000",str(PROGRAM)],
                          data+b"\n")
        try:
            result = decode(output)
        except (ValueError, RecursionError):
            raise Denial("runtime_unavailable",503) from None
        if type(result) is not dict or result.keys() != {"allow"} or type(result["allow"]) is not bool:
            raise Denial("runtime_unavailable",503)
        if not result["allow"]:
            raise Denial("access_denied")


def registration():
    return {"schema":"HAP-1","adapter_id":"tl-auth","adapter_version":"0.1.0",
            "host_profile":"linux-owned-loopback-fixtures","owner":"Thirsty's Projects LLC",
            "adapter_sha256":digest(b"".join((BASE/name).read_bytes() for name in
                                             ("core.py","oauth.py","http.py","cli.py","access.thirsty","access.tarl"))),
            "declared_capabilities":[
                {"capability_id":cap,"action":action,"resource_selector":f"local-{cap}",
                 "input_schema_ref":"contracts/fixture.md#endpoints","output_schema_ref":"contracts/fixture.md#records",
                 "max_bytes":LIMIT,"timeout_ms":20000,"effect_class":action}
                for cap,action in (("authorize","write"),("exchange","write"),("refresh","write"),
                                   ("revoke","write"),("resource-read","read"),("resource-write","write"))]}
