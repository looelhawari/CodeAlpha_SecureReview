"""
PATCHED demo app. Each fix targets one of the rules VulnHunter flags in
vulnerable_app/app.py.

Run a clean scan:
    python -m vulnhunter scan fixed_app/
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import socket
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import bcrypt
import requests
from flask import Flask, abort, redirect, render_template, request, url_for
from werkzeug.utils import secure_filename

from fixed_app.config import API_KEY  # noqa: F401

app = Flask(__name__)
ALLOWED_REDIRECT_PREFIXES = ("/dashboard", "/profile", "/")
BASE_DIR = Path(__file__).resolve().parent
PUBLIC_DOCS = (BASE_DIR / "public_docs").resolve()


# --- R001 fix: parameterized query -----------------------------------
@app.get("/user")
def user_lookup():
    import sqlite3
    try:
        user_id = int(request.args.get("id", "1"))
    except ValueError:
        abort(400)
    con = sqlite3.connect(os.getenv("DB_PATH", "instance/users.db"))
    cur = con.cursor()
    cur.execute("SELECT id, username FROM users WHERE id = ?", (user_id,))
    row = cur.fetchone()
    return {"user": row}


# --- R002 fix: subprocess without shell + strict validation ----------
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9.\-]{1,253}$")

@app.get("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    if not _HOSTNAME_RE.match(host):
        abort(400)
    out = subprocess.check_output(["ping", "-n", "1", host], shell=False)
    return {"output": out.decode(errors="replace")}


# --- R003 fix: fixed template file, user data as variable ------------
@app.get("/hello")
def hello():
    name = request.args.get("name", "world")
    # Jinja auto-escapes by default; we no longer build the template from input.
    return render_template("hello.html", name=name)


# --- R005 fix: bcrypt instead of MD5 ---------------------------------
@app.post("/register")
def register():
    pw = request.form["password"].encode()
    pw_hash = bcrypt.hashpw(pw, bcrypt.gensalt())
    return {"hash": pw_hash.decode()}


# --- R006 fix: explicitly refuse pickle from request data -----------
@app.post("/restore")
def restore():
    import json
    try:
        obj = json.loads(request.data)
    except json.JSONDecodeError:
        abort(400)
    return {"restored": str(obj)}


# --- R007 fix: allow-list relative paths only -----------------------
@app.get("/go")
def go():
    target = request.args.get("next", "/")
    if not any(target.startswith(p) for p in ALLOWED_REDIRECT_PREFIXES):
        abort(400)
    return redirect(target)


# --- R008 fix: validate URL host against allow-list, block private IPs
ALLOWED_HOSTS = {"api.example.com", "status.example.com"}

@app.get("/fetch")
def fetch():
    raw = request.args.get("url", "")
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or parsed.hostname not in ALLOWED_HOSTS:
        abort(400)
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(parsed.hostname))
    except (socket.gaierror, ValueError):
        abort(400)
    if ip.is_private or ip.is_loopback or ip.is_link_local:
        abort(400)
    resp = requests.get(raw, timeout=5)  # vulnhunter: ignore R008  -- validated above
    return {"status": resp.status_code, "len": len(resp.content)}


# --- R009 fix: secure_filename + constrained base directory ---------
@app.get("/read")
def read_file():
    name = secure_filename(request.args.get("path", "README.md"))
    target = (PUBLIC_DOCS / name).resolve()
    if not str(target).startswith(str(PUBLIC_DOCS) + os.sep):
        abort(400)
    if not target.exists():
        abort(404)
    return {"content": target.read_text(encoding="utf-8")}


# --- R010 fix: debug from env, defaulting to False ------------------
if __name__ == "__main__":
    debug = os.getenv("FLASK_DEBUG") == "1"
    app.run(host="127.0.0.1", port=5000, debug=debug)
