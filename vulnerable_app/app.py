"""
VULNERABLE DEMO APP — do NOT deploy.

Each function below contains exactly one planted vulnerability mapped to
a VulnHunter rule. Comments name the rule that should fire.
"""
from __future__ import annotations

import hashlib
import os
import pickle
import sqlite3
import subprocess
from urllib.parse import urlparse

import requests
from flask import Flask, redirect, render_template_string, request, send_file

from vulnerable_app.config import API_KEY  # noqa: F401 (R004 lives in config.py)

app = Flask(__name__)
DB = "instance/users.db"


# --- R001: SQL injection via f-string in execute() -------------------
@app.get("/user")
def user_lookup():
    user_id = request.args.get("id", "1")
    con = sqlite3.connect(DB)
    cur = con.cursor()
    cur.execute(f"SELECT id, username FROM users WHERE id = {user_id}")  # VULN R001
    row = cur.fetchone()
    return {"user": row}


# --- R002: command injection via subprocess(shell=True) ---------------
@app.get("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    out = subprocess.check_output(f"ping -n 1 {host}", shell=True)  # VULN R002
    return {"output": out.decode(errors="replace")}


# --- R003: XSS via render_template_string with user data --------------
@app.get("/hello")
def hello():
    name = request.args.get("name", "world")
    template = f"<h1>Hello, {name}!</h1>"
    return render_template_string(template)  # VULN R003


# --- R005: weak hash for password storage -----------------------------
@app.post("/register")
def register():
    pw = request.form["password"]
    pw_hash = hashlib.md5(pw.encode()).hexdigest()  # VULN R005
    # ... store pw_hash ...
    return {"hash": pw_hash}


# --- R006: insecure pickle deserialization of request data ------------
@app.post("/restore")
def restore():
    blob = request.data
    obj = pickle.loads(blob)  # VULN R006
    return {"restored": str(obj)}


# --- R007: open redirect ----------------------------------------------
@app.get("/go")
def go():
    target = request.args.get("next", "/")
    return redirect(target)  # VULN R007


# --- R008: SSRF — requests.get with user-controlled URL --------------
@app.get("/fetch")
def fetch():
    url = request.args.get("url")
    resp = requests.get(url, timeout=5)  # VULN R008
    return {"status": resp.status_code, "len": len(resp.content)}


# --- R009: path traversal — open() with user input -------------------
@app.get("/read")
def read_file():
    path = request.args.get("path", "README.md")
    with open(path, "r", encoding="utf-8") as fh:  # VULN R009
        return {"content": fh.read()}


# --- R010: debug mode enabled in app.run() ---------------------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)  # VULN R010
