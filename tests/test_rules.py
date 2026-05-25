"""Each rule should fire on a tiny purpose-built snippet and stay quiet otherwise."""
import ast
import textwrap

import pytest

from vulnhunter.rules import (
    r001_sql_injection, r002_command_injection, r003_xss_render,
    r004_hardcoded_secret, r005_weak_hash, r006_insecure_pickle,
    r007_open_redirect, r008_ssrf, r009_path_traversal, r010_debug_mode,
)


def _run(rule, src: str):
    src = textwrap.dedent(src)
    tree = ast.parse(src)
    return rule.check(tree, src, "<test>")


# ---------- R001 ----------
def test_r001_fires_on_fstring_execute():
    r = r001_sql_injection.Rule001SqlInjection()
    out = _run(r, """
        cur.execute(f"SELECT * FROM u WHERE id = {uid}")
    """)
    assert len(out) == 1

def test_r001_quiet_on_parameterized():
    r = r001_sql_injection.Rule001SqlInjection()
    out = _run(r, """
        cur.execute("SELECT * FROM u WHERE id = ?", (uid,))
    """)
    assert out == []


# ---------- R002 ----------
def test_r002_fires_on_shell_true():
    r = r002_command_injection.Rule002CommandInjection()
    out = _run(r, """
        import subprocess
        subprocess.run("ls", shell=True)
    """)
    assert len(out) == 1

def test_r002_quiet_on_arg_list():
    r = r002_command_injection.Rule002CommandInjection()
    out = _run(r, """
        import subprocess
        subprocess.run(["ls", "-la"], shell=False)
    """)
    assert out == []


# ---------- R003 ----------
def test_r003_fires_on_fstring_template():
    r = r003_xss_render.Rule003XssRender()
    out = _run(r, """
        from flask import render_template_string, request
        name = request.args.get("name")
        render_template_string(f"<h1>{name}</h1>")
    """)
    assert len(out) == 1


# ---------- R004 ----------
def test_r004_fires_on_hardcoded_secret():
    r = r004_hardcoded_secret.Rule004HardcodedSecret()
    out = _run(r, """
        API_KEY = "sk-live-1234567890abcdef1234567890"
    """)
    assert len(out) == 1

def test_r004_quiet_on_env_var():
    r = r004_hardcoded_secret.Rule004HardcodedSecret()
    out = _run(r, """
        import os
        API_KEY = os.getenv("API_KEY", "")
    """)
    assert out == []


# ---------- R005 ----------
def test_r005_fires_on_md5():
    r = r005_weak_hash.Rule005WeakHash()
    out = _run(r, """
        import hashlib
        hashlib.md5(b"pw").hexdigest()
    """)
    assert len(out) == 1

def test_r005_quiet_on_sha256():
    r = r005_weak_hash.Rule005WeakHash()
    out = _run(r, """
        import hashlib
        hashlib.sha256(b"pw").hexdigest()
    """)
    assert out == []


# ---------- R006 ----------
def test_r006_fires_on_pickle_loads():
    r = r006_insecure_pickle.Rule006InsecurePickle()
    out = _run(r, """
        import pickle
        pickle.loads(data)
    """)
    assert len(out) == 1

def test_r006_quiet_on_yaml_safe_load():
    r = r006_insecure_pickle.Rule006InsecurePickle()
    out = _run(r, """
        import yaml
        yaml.safe_load(data)
    """)
    assert out == []


# ---------- R007 ----------
def test_r007_fires_on_open_redirect():
    r = r007_open_redirect.Rule007OpenRedirect()
    out = _run(r, """
        from flask import redirect, request
        redirect(request.args.get("next"))
    """)
    assert len(out) == 1


# ---------- R008 ----------
def test_r008_fires_on_user_url():
    r = r008_ssrf.Rule008Ssrf()
    out = _run(r, """
        import requests
        from flask import request
        requests.get(request.args.get("url"))
    """)
    assert len(out) == 1

def test_r008_quiet_on_hardcoded_url():
    r = r008_ssrf.Rule008Ssrf()
    out = _run(r, """
        import requests
        requests.get("https://api.example.com/v1/health")
    """)
    assert out == []


# ---------- R009 ----------
def test_r009_fires_on_open_user_path():
    r = r009_path_traversal.Rule009PathTraversal()
    out = _run(r, """
        from flask import request
        open(request.args.get("path"))
    """)
    assert len(out) == 1


# ---------- R010 ----------
def test_r010_fires_on_app_run_debug():
    r = r010_debug_mode.Rule010DebugMode()
    out = _run(r, """
        app.run(debug=True)
    """)
    assert len(out) == 1

def test_r010_fires_on_app_debug_attr():
    r = r010_debug_mode.Rule010DebugMode()
    out = _run(r, """
        app.debug = True
    """)
    assert len(out) == 1
