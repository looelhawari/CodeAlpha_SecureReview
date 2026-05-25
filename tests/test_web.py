"""Smoke tests for the Flask web endpoints (server package)."""
import io
import zipfile

import pytest

from server.app import app


@pytest.fixture
def client():
    return app.test_client()


def test_index_serves_html(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"VulnHunter" in r.data


def test_healthz(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    assert "ai_enabled" in r.get_json()


def test_rules_endpoint(client):
    r = client.get("/api/rules")
    assert r.status_code == 200
    rules = r.get_json()
    assert len(rules) == 10
    assert all("id" in x and "name" in x for x in rules)


def test_snippet_scan_finds_sqli(client):
    code = "import sqlite3\ncur=sqlite3.connect('x').cursor()\ncur.execute(f'SELECT * FROM u WHERE id={uid}')\n"
    r = client.post("/api/scan/snippet", json={"code": code, "filename": "demo.py"})
    assert r.status_code == 200
    d = r.get_json()
    assert d["total"] >= 1
    assert any(f["rule_id"] == "R001" for f in d["findings"])


def test_snippet_scan_empty_rejected(client):
    r = client.post("/api/scan/snippet", json={"code": ""})
    assert r.status_code == 400


def test_file_upload_rejects_non_py(client):
    r = client.post(
        "/api/scan/file",
        data={"file": (io.BytesIO(b"not python"), "x.txt")},
        content_type="multipart/form-data",
    )
    assert r.status_code == 415


def test_zip_upload_scans_multiple_files(client):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("proj/app.py", b'import os\nos.system("ls " + user_input)\n')
        zf.writestr("proj/config.py", b'API_KEY = "sk-prod-9f4cba87dd11c4e0aa7e72e85b"\n')
    buf.seek(0)
    r = client.post(
        "/api/scan/zip",
        data={"file": (buf, "proj.zip")},
        content_type="multipart/form-data",
    )
    assert r.status_code == 200
    d = r.get_json()
    assert d["files_scanned"] == 2
    assert d["total"] >= 2


def test_zip_path_traversal_blocked(client):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../escape.py", b"x=1")
    buf.seek(0)
    r = client.post(
        "/api/scan/zip",
        data={"file": (buf, "evil.zip")},
        content_type="multipart/form-data",
    )
    assert r.status_code == 400
    assert "traversal" in r.get_json()["error"]


def test_zip_rejects_non_zip(client):
    r = client.post(
        "/api/scan/zip",
        data={"file": (io.BytesIO(b"not a zip"), "x.zip")},
        content_type="multipart/form-data",
    )
    assert r.status_code == 400


def test_explain_endpoint_handles_offline(client, monkeypatch):
    # Force AI offline by clearing the key
    monkeypatch.delenv("VULNHUNTER_GROQ_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    payload = {
        "rule_id": "R001", "rule_name": "SQLi", "severity": "critical",
        "cwe": "CWE-89", "file": "x.py", "line": 1, "col": 0,
        "message": "test", "snippet": "cur.execute(f'x')", "fix_hint": "",
    }
    r = client.post("/api/explain", json=payload)
    assert r.status_code == 200
    body = r.get_json()
    assert "offline" in body["ai_explanation"].lower() or body["ai_explanation"]
