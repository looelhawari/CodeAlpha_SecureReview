# CodeAlpha_SecureReview · VulnHunter

> An AST-based Python static analyzer with **AI-augmented explanations** and a **drag-drop web app** — built and used to audit a real Flask codebase end-to-end.

This repo ships **three deliverables in one**:

1. **`vulnerable_app/`** — a deliberately-insecure Flask app containing 10 planted OWASP-Top-10 bugs (the **audit target**).
2. **`vulnhunter/` + `server/`** — a custom AST scanner and a Flask web UI that finds those bugs (the **audit tools**).
3. **`fixed_app/`** + [`AUDIT_REPORT.md`](AUDIT_REPORT.md) — the patched codebase and a formal consultancy-style write-up (the **deliverable**).

Built for the **CodeAlpha Cyber Security Internship — Task 3**.

🔗 **Repo:** https://github.com/looelhawari/CodeAlpha_SecureReview
📄 **Audit report:** [`AUDIT_REPORT.md`](AUDIT_REPORT.md)
📺 **Walkthrough video:** *(coming soon — link will be added here and in the LinkedIn post)*

---

## How this maps to the CodeAlpha Task 3 brief

| CodeAlpha requirement | How this project delivers it |
|---|---|
| Select a programming language and application to audit | **Python · Flask 3.x.** Target: [`vulnerable_app/`](vulnerable_app/) (~100 LOC across 2 files, 7 endpoints) |
| Perform a code review to identify security vulnerabilities | **10 findings confirmed** by manual triage and reproduced in [`AUDIT_REPORT.md`](AUDIT_REPORT.md) §4 |
| Use tools like static analyzers or manual inspection methods | **Built a custom AST scanner** (`vulnhunter/`) with 10 OWASP rules + taint flow + AI second-opinion. Every finding was also manually verified. |
| Provide recommendations and best practices for secure coding | Every finding ships with a `fix_hint`, an AI-written code patch, and a generic best-practice rule (see [`AUDIT_REPORT.md`](AUDIT_REPORT.md) §5) |
| Document findings and suggest remediation steps for safer code | This README + the formal **[`AUDIT_REPORT.md`](AUDIT_REPORT.md)** + a patched **[`fixed_app/`](fixed_app/)** that passes a clean re-scan |

## What's inside (at a glance)

| Capability | Description |
|---|---|
| 🔎 **Static scanner** | 10 AST rules covering SQLi, command injection, XSS, hardcoded secrets, weak hash, insecure pickle, open redirect, SSRF, path traversal, Flask debug mode |
| 🧠 **Taint flow** | Tracks variables assigned from `request.*` so vulnerabilities are caught even when the unsafe value isn't inline at the sink |
| 🤖 **AI augmentation** | Groq `qwen/qwen3-32b` writes a plain-English explanation + code patch for every finding |
| 🌐 **Web app** | Drag-drop a `.py` file, paste a snippet, or upload a `.zip` — get findings in your browser with per-finding "Explain with AI" buttons |
| 📊 **Reports** | JSON (CI-friendly) + standalone HTML (severity-coloured, CWE-linked) |
| 🛡️ **CI gate** | `--fail-on-blocking` returns exit code 2 on any critical/high finding |
| 🗒️ **Audit deliverable** | [`AUDIT_REPORT.md`](AUDIT_REPORT.md) — formal, consultancy-style 1-page write-up |

## The 10 detection rules

| ID | Vulnerability | CWE | Severity |
|---|---|---|---|
| **R001** | SQL injection via `execute(f"...")` | CWE-89 | critical |
| **R002** | Command injection (`shell=True`, `os.system`) | CWE-78 | critical |
| **R003** | XSS via `render_template_string` | CWE-79 | high |
| **R004** | Hardcoded secret / API key | CWE-798 | high |
| **R005** | Weak hash (MD5/SHA1) for credentials | CWE-327 | medium |
| **R006** | Insecure deserialisation (pickle / yaml.load / marshal) | CWE-502 | critical |
| **R007** | Open redirect | CWE-601 | medium |
| **R008** | SSRF | CWE-918 | high |
| **R009** | Path traversal in `open()` / `send_file` | CWE-22 | high |
| **R010** | Flask debug mode enabled | CWE-489 | medium |

Full detection logic lives in [`vulnhunter/rules/`](vulnhunter/rules/) — each rule is one pure-function file.

## Setup

```bash
git clone https://github.com/looelhawari/CodeAlpha_SecureReview.git
cd CodeAlpha_SecureReview
pip install -r requirements.txt
cp .env.example .env       # then paste your Groq API key
```

## Usage

### 🌐 Web app (drag-drop / paste / upload)

```bash
python -m server
# → http://localhost:5067
```

Three input modes in the browser:

| Mode | What it does |
|---|---|
| **📄 Drop file** | Upload a single `.py` |
| **📝 Paste code** | Quick check, nothing saved |
| **📦 Upload .zip** | Scans every `.py` in your project (max 25 MB extracted, 500 files) |

Each finding ships with an **"✨ Explain & suggest fix"** button that asks the AI for a plain-English analysis plus a code patch. There's also an **"Explain all with AI"** button at the top.

Safety: every uploaded file is **parsed** by `ast.parse`, **never executed**. Path-traversal zip entries are blocked. Temp directories are removed after every scan.

### 🖥️ CLI

```bash
# Scan the deliberately-vulnerable demo
python -m vulnhunter scan vulnerable_app/

# Same, with HTML + JSON reports
python -m vulnhunter scan vulnerable_app/ --report reports/vuln.html --json reports/vuln.json

# Confirm fixed_app is clean (returns exit 0)
python -m vulnhunter scan fixed_app/ --fail-on-blocking

# Skip the AI calls for fast offline scans
python -m vulnhunter scan vulnerable_app/ --no-ai

# List all built-in rules
python -m vulnhunter list-rules
```

Sample CLI output:

```
VulnHunter v0.1.0
Scanning vulnerable_app/...
Found 10 finding(s) across 2 file(s):
  [CRITICAL] R001  vulnerable_app/app.py:31  SQL injection via string formatting
  [CRITICAL] R002  vulnerable_app/app.py:40  Command injection (shell=True or os.system)
  [CRITICAL] R006  vulnerable_app/app.py:65  Insecure deserialization (pickle / yaml.load / marshal)
  [HIGH    ] R003  vulnerable_app/app.py:49  XSS via render_template_string
  [HIGH    ] R008  vulnerable_app/app.py:80  Server-Side Request Forgery (SSRF)
  [HIGH    ] R009  vulnerable_app/app.py:88  Path traversal in file open / send_file
  [HIGH    ] R004  vulnerable_app/config.py:4  Hardcoded secret / API key
  [MEDIUM  ] R005  vulnerable_app/app.py:56  Weak hash (MD5/SHA1) for credentials
  [MEDIUM  ] R007  vulnerable_app/app.py:73  Open redirect
  [MEDIUM  ] R010  vulnerable_app/app.py:94  Flask debug mode enabled
```

## How the scanner works

```
   .py files
       │
       ▼                  ┌────────────┐
   ast.parse()    ──────▶ │  10 Rules  │
       │                  └─────┬──────┘
       ▼                        │ emit Finding
   Taint flow pass              ▼
   (request.* tracking) ──▶ Aggregator
                                │
                                ├─▶ AI commentary (Groq qwen/qwen3-32b)
                                ├─▶ HTML report
                                └─▶ JSON output (CI-friendly)
```

Each rule subclasses `vulnhunter.rules.base.Rule` and implements `check(tree, source, filename)`. Rules are **pure functions over the AST** — no execution of the audited code.

For tricky cases that the heuristic can't unambiguously resolve, an inline suppression syntax is supported (used once in `fixed_app/`):

```python
resp = requests.get(raw, timeout=5)  # vulnhunter: ignore R008  -- validated above
```

## Project layout

```
vulnhunter/             # scanner core (CLI uses this)
├── __main__.py
├── cli.py              # argparse + dispatch
├── scanner.py          # AST loader + rule runner + suppression handling
├── reporter.py         # HTML + JSON writers
├── ai.py               # Groq integration
├── groq_client.py
└── rules/
    ├── base.py         # Rule, Finding, taint helpers
    ├── r001_sql_injection.py
    ├── r002_command_injection.py
    ├── ...
    └── r010_debug_mode.py

server/                 # Flask web UI (drag-drop / paste / zip)
├── __main__.py
├── app.py              # /api/scan/{snippet,file,zip} + /api/explain
├── templates/
│   └── index.html
└── static/
    ├── styles.css
    └── app.js

vulnerable_app/         # ⚠️ audit target — 10 planted vulns
fixed_app/              # ✅ patched version (re-scan is clean)
tests/                  # 29 pytest tests (10 rule unit tests + 8 web tests + scanner E2E)
reports/                # generated HTML/JSON reports go here
docs/
AUDIT_REPORT.md         # 📄 formal Task 3 audit deliverable
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -v
```

29 tests, currently 100% passing:

- 17 rule-level unit tests (each rule fires on a small bad snippet AND stays quiet on a safe one)
- 2 end-to-end scanner tests (vulnerable_app produces all 10 rules; fixed_app is clean)
- 10 web-app tests (snippet / file / zip endpoints + security guards + AI-offline graceful handling)

## CI integration example

```yaml
# .github/workflows/sast.yml
- run: |
    pip install -r requirements.txt
    python -m vulnhunter scan src/ --no-ai --json sast.json --fail-on-blocking
```

Exit code 2 = critical or high finding → the PR build goes red.

## Limitations & honest scope

- **10 rules.** A solid OWASP-Top-10 slice but not 50. Easily extensible — drop a new file in `vulnhunter/rules/`, register it in `rules/__init__.py`.
- **Python only.** AST-based and Python-specific.
- **Intra-procedural taint flow.** Module-scope only; doesn't follow values across function boundaries the way Bandit Pro or CodeQL would.
- **Inline suppression** (`# vulnhunter: ignore`) is on the honor system — like every SAST tool, it can hide real issues if abused. Code review should flag suspicious suppressions.

## Submission checklist (CodeAlpha)

- [x] Source code uploaded to GitHub as `CodeAlpha_SecureReview`
- [x] README explains setup, usage, and maps to every Task 3 requirement
- [x] [`AUDIT_REPORT.md`](AUDIT_REPORT.md) provides the formal write-up with findings + remediation
- [x] Vulnerable target + fixed version + scanner + web UI all included
- [ ] LinkedIn post tagging **@CodeAlpha** with the GitHub link and a short demo video
- [ ] Submission form filled out

## License

MIT — see [LICENSE](LICENSE).

## Ethics & disclaimer

`vulnerable_app/` is **intentionally insecure** for educational purposes. Do not deploy it to a network. The scanner only **parses** code; it never executes it. Run audits only on code you own or have authorisation to review.

---

#CodeAlpha · Task 3 · Cyber Security Internship
