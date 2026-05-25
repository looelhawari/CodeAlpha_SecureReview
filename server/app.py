"""VulnHunter Web — drag-drop / paste / zip-upload interface.

Endpoints:
    GET  /                      - SPA shell
    POST /api/scan/snippet      - accepts {code: "...", filename: "x.py"}
    POST /api/scan/file         - multipart upload of a single .py file
    POST /api/scan/zip          - multipart upload of a .zip; extracted + scanned
    POST /api/explain           - per-finding AI augmentation (so initial scan stays fast)
    GET  /api/rules             - lists detection rules

Security: every uploaded file is parsed by ast.parse; nothing is *executed*.
Zip extraction is size-capped and rejects path-traversal entries. Temp
directories are removed in a finally block.
"""
from __future__ import annotations

import io
import os
import shutil
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from flask import Flask, jsonify, request, send_from_directory
from werkzeug.utils import secure_filename

from vulnhunter.ai import augment_findings, _client as _ai_client
from vulnhunter.rules import all_rules
from vulnhunter.rules.base import Finding
from vulnhunter.scanner import Scanner

HERE = Path(__file__).parent
STATIC_DIR = HERE / "static"
TEMPLATES_DIR = HERE / "templates"

# Safety caps
MAX_UPLOAD_BYTES = 5 * 1024 * 1024          # 5 MB per upload
MAX_FILES_IN_ZIP = 500
MAX_TOTAL_UNZIP_BYTES = 25 * 1024 * 1024    # 25 MB after extraction
ALLOWED_SUFFIXES = {".py"}


def _make_app() -> Flask:
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES

    # ----- static & template routes -----
    @app.get("/")
    def index():
        return (TEMPLATES_DIR / "index.html").read_text(encoding="utf-8")

    @app.get("/static/<path:filename>")
    def static_file(filename: str):
        return send_from_directory(STATIC_DIR, filename)

    @app.get("/healthz")
    def healthz():
        return jsonify({"ok": True, "ai_enabled": _ai_client().is_configured})

    @app.get("/api/rules")
    def list_rules():
        return jsonify([
            {"id": r.id, "name": r.name, "severity": r.severity, "cwe": r.cwe}
            for r in all_rules()
        ])

    # ----- scan: code snippet -----
    @app.post("/api/scan/snippet")
    def scan_snippet():
        data = request.get_json(silent=True) or {}
        code = data.get("code", "")
        filename = secure_filename(data.get("filename", "snippet.py")) or "snippet.py"
        if not code or not code.strip():
            return jsonify({"error": "empty code"}), 400
        if len(code) > MAX_UPLOAD_BYTES:
            return jsonify({"error": "snippet too large"}), 413

        with tempfile.TemporaryDirectory(prefix="vh_snippet_") as tmp:
            target = Path(tmp) / filename
            target.write_text(code, encoding="utf-8")
            findings = Scanner().scan_file(target)
            return jsonify(_findings_payload(findings, label=filename, tmp_root=tmp))

    # ----- scan: single uploaded file -----
    @app.post("/api/scan/file")
    def scan_file():
        if "file" not in request.files:
            return jsonify({"error": "no file field"}), 400
        f = request.files["file"]
        if not f.filename:
            return jsonify({"error": "no filename"}), 400
        name = secure_filename(f.filename) or "uploaded.py"
        if Path(name).suffix.lower() not in ALLOWED_SUFFIXES:
            return jsonify({"error": "only .py files are accepted"}), 415

        with tempfile.TemporaryDirectory(prefix="vh_file_") as tmp:
            target = Path(tmp) / name
            f.save(target)
            findings = Scanner().scan_file(target)
            return jsonify(_findings_payload(findings, label=name, tmp_root=tmp))

    # ----- scan: zip of a project -----
    @app.post("/api/scan/zip")
    def scan_zip():
        if "file" not in request.files:
            return jsonify({"error": "no file field"}), 400
        f = request.files["file"]
        name = secure_filename(f.filename or "")
        if not name.lower().endswith(".zip"):
            return jsonify({"error": "expected a .zip"}), 415

        blob = f.read()
        try:
            zf = zipfile.ZipFile(io.BytesIO(blob))
        except zipfile.BadZipFile:
            return jsonify({"error": "not a valid zip file"}), 400

        tmp = tempfile.mkdtemp(prefix="vh_zip_")
        try:
            total = 0
            count = 0
            for info in zf.infolist():
                if info.is_dir():
                    continue
                # Path-traversal guard MUST run before any other filter so
                # we never silently drop something we should hard-reject.
                normalized = os.path.normpath(info.filename).replace("\\", "/")
                if normalized.startswith("../") or normalized == ".." or os.path.isabs(normalized):
                    return jsonify({"error": f"path traversal blocked: {info.filename}"}), 400
                # Skip macOS metadata + dotfiles (basename, so not confused with "..")
                base = os.path.basename(normalized)
                if "__MACOSX" in normalized or base.startswith("."):
                    continue
                if Path(normalized).suffix.lower() not in ALLOWED_SUFFIXES:
                    continue
                total += info.file_size
                count += 1
                if count > MAX_FILES_IN_ZIP:
                    return jsonify({"error": f"too many files (> {MAX_FILES_IN_ZIP})"}), 413
                if total > MAX_TOTAL_UNZIP_BYTES:
                    return jsonify({"error": "zip exceeds extraction size limit"}), 413
                dest = Path(tmp) / normalized.replace("/", os.sep)
                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, dest.open("wb") as out:
                    shutil.copyfileobj(src, out)

            findings = Scanner().scan_path(tmp)
            return jsonify(_findings_payload(findings, label=name, tmp_root=tmp,
                                             extra={"files_scanned": count}))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    # ----- per-finding AI explanation -----
    @app.post("/api/explain")
    def explain_finding():
        data = request.get_json(silent=True) or {}
        # Reconstruct a minimal Finding for the AI helper
        try:
            f = Finding(
                rule_id=data["rule_id"], rule_name=data["rule_name"],
                severity=data["severity"], cwe=data.get("cwe", ""),
                file=data.get("file", "<snippet>"),
                line=int(data.get("line", 0)),
                col=int(data.get("col", 0)),
                message=data.get("message", ""),
                snippet=data.get("snippet", ""),
                fix_hint=data.get("fix_hint", ""),
            )
        except (KeyError, TypeError, ValueError) as e:
            return jsonify({"error": f"bad finding payload: {e}"}), 400

        client = _ai_client()
        if not client.is_configured:
            return jsonify({
                "ai_explanation": "(AI offline — set VULNHUNTER_GROQ_API_KEY in .env)",
                "ai_fix": "",
            })
        augment_findings([f])
        return jsonify({"ai_explanation": f.ai_explanation, "ai_fix": f.ai_fix})

    return app


def _findings_payload(findings: list[Finding], label: str, tmp_root: str,
                      extra: dict | None = None) -> dict[str, Any]:
    """Serialize findings, scrubbing tmp paths so the UI sees friendly names."""
    out: list[dict] = []
    summary: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        d = f.to_dict()
        # Strip the tmp prefix from filenames (it's noise in the UI).
        try:
            rel = os.path.relpath(d["file"], tmp_root)
            d["file"] = rel.replace("\\", "/")
        except ValueError:
            pass
        out.append(d)
        summary[f.severity] = summary.get(f.severity, 0) + 1
    payload = {
        "target": label,
        "scanned_at": time.time(),
        "summary": summary,
        "total": len(out),
        "findings": out,
    }
    if extra:
        payload.update(extra)
    return payload


app = _make_app()
