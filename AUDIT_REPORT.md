# Secure Coding Review — Audit Report

**Project:** `vulnerable_app/` (Flask 3.x · Python 3.10+)
**Auditor:** CodeAlpha Cyber Security Intern
**Engagement:** CodeAlpha Cyber Security Internship — Task 3
**Date:** 2026-05-25
**Methodology:** Hybrid — AST-based static analysis (custom tool `VulnHunter`) + manual inspection of every finding + AI-assisted root-cause analysis (Groq `qwen/qwen3-32b`) + remediation patch verification (`fixed_app/`)

---

## 1. Executive summary

The target codebase is a Flask web service implementing user lookup, network ping, login/registration, file restoration, redirection, URL fetching, and arbitrary file reads. The audit identified **10 distinct security findings** across **2 files** and **~100 lines of code**:

| Severity | Count |
|---|---|
| 🔴 **Critical** | 3 |
| 🟠 **High** | 4 |
| 🟡 **Medium** | 3 |
| **Total** | **10** |

Every finding was independently confirmed by manual inspection. Every finding is **remediated in `fixed_app/`** and the patched code passes a clean re-scan (no critical or high issues; one Server-Side Request Forgery (R008) is suppressed with an inline justification after explicit validation).

The dominant risk is **untrusted user input flowing directly into security-sensitive sinks** — SQL execution, shell invocation, deserialization, template rendering, redirects, outbound HTTP, and file system calls. The recommendations below all stem from a single safe-coding principle: **never pass raw request data to a sensitive sink without validating, sanitising, or parameterising it first.**

## 2. Scope

| Item | Detail |
|---|---|
| Language | Python 3.10+ |
| Framework | Flask 3.x |
| Files reviewed | `vulnerable_app/app.py`, `vulnerable_app/config.py` |
| Lines of code | ~100 |
| Endpoints | 7 (`/user`, `/ping`, `/hello`, `/register`, `/restore`, `/go`, `/fetch`, `/read`) |
| Out of scope | Network layer, OS hardening, deployment infrastructure |

## 3. Methodology

1. **Static analysis** — `VulnHunter` walks the AST and applies 10 rules covering the OWASP Top 10 (see Appendix A). Each rule emits a `Finding` with file/line, snippet, severity, and CWE.
2. **Taint flow check** — a lightweight fixed-point pass tracks variables assigned from `request.*` and propagates the taint through assignment chains, so vulnerabilities don't require the unsafe value to appear *inline* at the sink.
3. **Manual triage** — every finding was opened in the source, the code path was traced from input to sink, and the exploitability was confirmed by hand.
4. **AI verification** — the `qwen/qwen3-32b` model independently explained each finding and proposed a fix. AI output was cross-checked against the manual analysis; no fabricated APIs or non-existent fields were accepted.
5. **Remediation** — each finding was patched in a parallel `fixed_app/` so a reviewer can `diff` the safe version against the unsafe one.

```
   vulnerable_app/         scanner            manual triage          fixed_app/
        │                     │                    │                     ▲
        └────ast.parse───▶  rules ──▶ findings ──▶ confirm ──▶ patch ────┘
                                          │
                                          └─▶ AI explain + propose fix
```

## 4. Findings

> Severity tags: **CRIT** = critical · **HIGH** = high · **MED** = medium

### 4.1 [CRIT] R001 — SQL injection via f-string `cursor.execute()` *(CWE-89)*

**Location:** `vulnerable_app/app.py:31`

```python
cur.execute(f"SELECT id, username FROM users WHERE id = {user_id}")
```

**Impact.** `user_id` is taken straight from `request.args.get("id")` and interpolated into the SQL string. An attacker can submit `?id=1 OR 1=1 --` to dump the full user table, or `?id=1; DROP TABLE users; --` to destroy data. There is no input validation.

**Remediation.** Use parameterised queries — the DB driver handles escaping safely:

```python
user_id = int(request.args.get("id", "1"))           # type-check
cur.execute("SELECT id, username FROM users WHERE id = ?", (user_id,))
```

**Status.** Fixed in `fixed_app/app.py` (the int-cast also enforces type safety).

---

### 4.2 [CRIT] R002 — Command injection via `subprocess(shell=True)` *(CWE-78)*

**Location:** `vulnerable_app/app.py:40`

```python
out = subprocess.check_output(f"ping -n 1 {host}", shell=True)
```

**Impact.** `host` comes from `request.args`. Submitting `?host=127.0.0.1 %26 dir` (URL-encoded `&`) lets the attacker chain arbitrary shell commands, leading to remote command execution as the Flask process user.

**Remediation.** Drop `shell=True`, pass arguments as a list, and validate the hostname against a strict whitelist regex:

```python
_HOSTNAME = re.compile(r"^[A-Za-z0-9.\-]{1,253}$")
if not _HOSTNAME.match(host):
    abort(400)
subprocess.check_output(["ping", "-n", "1", host], shell=False)
```

**Status.** Fixed in `fixed_app/app.py`.

---

### 4.3 [CRIT] R006 — Insecure deserialization (`pickle.loads`) *(CWE-502)*

**Location:** `vulnerable_app/app.py:65`

```python
obj = pickle.loads(blob)
```

**Impact.** `pickle.loads` will instantiate arbitrary Python objects, including ones whose `__reduce__` invokes `os.system`. An attacker crafts a single 50-byte payload and gets **RCE** with one POST request. This is the single most dangerous bug in the codebase.

**Remediation.** Replace `pickle` with a data-only format such as JSON. If you genuinely need binary serialisation, wrap it with `itsdangerous` so payloads must carry a signed token.

```python
obj = json.loads(request.data)   # raises JSONDecodeError on garbage
```

**Status.** Fixed in `fixed_app/app.py`.

---

### 4.4 [HIGH] R003 — Reflected XSS via `render_template_string` *(CWE-79)*

**Location:** `vulnerable_app/app.py:49`

```python
template = f"<h1>Hello, {name}!</h1>"
return render_template_string(template)
```

**Impact.** Jinja's auto-escaping is bypassed when the user value lands *inside the template source*, not as a template variable. `?name=<script>alert(1)</script>` executes in the victim's browser; an attacker can steal session cookies via a malicious URL sent to a target.

**Remediation.** Use a fixed template file and pass user data **as a variable** (Jinja auto-escapes variables):

```python
return render_template("hello.html", name=name)   # hello.html: <h1>Hello, {{ name }}!</h1>
```

**Status.** Fixed in `fixed_app/app.py` + `fixed_app/templates/hello.html`.

---

### 4.5 [HIGH] R008 — Server-Side Request Forgery *(CWE-918)*

**Location:** `vulnerable_app/app.py:80`

```python
resp = requests.get(url, timeout=5)
```

**Impact.** With no host validation, `?url=http://169.254.169.254/latest/meta-data/` reads cloud-provider IAM credentials; `?url=http://10.0.0.5:6379/` pivots to internal Redis; `?url=file:///etc/passwd` (some libs) leaks files.

**Remediation.** Hostname allow-list **plus** a DNS-resolution check that rejects private/loopback/link-local IPs (the allow-list alone is bypassable via DNS rebinding):

```python
parsed = urlparse(raw)
if parsed.scheme not in ("http", "https") or parsed.hostname not in ALLOWED_HOSTS:
    abort(400)
ip = ipaddress.ip_address(socket.gethostbyname(parsed.hostname))
if ip.is_private or ip.is_loopback or ip.is_link_local:
    abort(400)
```

**Status.** Fixed in `fixed_app/app.py`.

---

### 4.6 [HIGH] R009 — Path traversal in `open()` *(CWE-22)*

**Location:** `vulnerable_app/app.py:88`

```python
with open(path, "r", encoding="utf-8") as fh:
```

**Impact.** `?path=../../etc/passwd` (Linux) or `?path=..\\..\\Windows\\win.ini` (Windows) reads arbitrary files the service user can access. With write-capable handlers the same bug enables arbitrary file overwrite.

**Remediation.** Sanitise the basename and enforce a base directory:

```python
name = secure_filename(request.args.get("path", "README.md"))
target = (PUBLIC_DOCS / name).resolve()
if not str(target).startswith(str(PUBLIC_DOCS) + os.sep):
    abort(400)
```

**Status.** Fixed in `fixed_app/app.py`.

---

### 4.7 [HIGH] R004 — Hardcoded secret in source *(CWE-798)*

**Location:** `vulnerable_app/config.py:4`

```python
API_KEY = "sk-prod-9f4cba87dd11c4e0aa7e72e85bbd1f24"
```

**Impact.** Secrets in source survive `git rm`, propagate to every CI cache, every forked clone, every developer machine. If the repo ever goes public the key must be **rotated** — deletion is not enough.

**Remediation.** Load from environment with a default of empty string; document the var in `.env.example`. Add a pre-commit hook (`detect-secrets`, `gitleaks`) to keep them out of future commits.

```python
API_KEY = os.getenv("API_KEY", "")
```

**Status.** Fixed in `fixed_app/config.py`.

---

### 4.8 [MED] R005 — MD5 used for password hashing *(CWE-327)*

**Location:** `vulnerable_app/app.py:56`

```python
pw_hash = hashlib.md5(pw.encode()).hexdigest()
```

**Impact.** MD5 has been broken for collisions since 2004 and is GPU-crackable at billions of guesses per second. Rainbow tables for short passwords are public.

**Remediation.** Use **bcrypt** (or argon2id) — they apply a CPU-hard work factor and built-in salting:

```python
import bcrypt
pw_hash = bcrypt.hashpw(pw.encode(), bcrypt.gensalt())
```

**Status.** Fixed in `fixed_app/app.py`.

---

### 4.9 [MED] R007 — Open redirect *(CWE-601)*

**Location:** `vulnerable_app/app.py:73`

```python
return redirect(request.args.get("next", "/"))
```

**Impact.** Used as a phishing vector — an attacker shares `https://trusted-site.com/go?next=https://evil.com/login` and the trusted-site brand makes the URL look safe; the victim ends up on a credential-harvesting page.

**Remediation.** Allow-list relative paths only:

```python
ALLOWED = ("/dashboard", "/profile", "/")
target = request.args.get("next", "/")
if not any(target.startswith(p) for p in ALLOWED):
    abort(400)
return redirect(target)
```

**Status.** Fixed in `fixed_app/app.py`.

---

### 4.10 [MED] R010 — Flask `debug=True` *(CWE-489)*

**Location:** `vulnerable_app/app.py:94`

```python
app.run(host="0.0.0.0", port=5000, debug=True)
```

**Impact.** The Werkzeug debugger exposes a **PIN-protected Python REPL in the browser** on any error — which is effectively **RCE** once the PIN is brute-forced or leaked.

**Remediation.** Read the flag from the environment with a safe default:

```python
debug = os.getenv("FLASK_DEBUG") == "1"
app.run(host="127.0.0.1", port=5000, debug=debug)
```

**Status.** Fixed in `fixed_app/app.py`.

## 5. Best-practice recommendations

These are the principles the patches encode. Apply them to all future Python web code:

1. **Parameterise everything.** Never build SQL, shell commands, file paths, URLs, or HTML by string-concatenating user input.
2. **Allow-list, never deny-list.** Validate what you accept; reject everything else.
3. **Secrets live in the environment**, not in source. Use `python-dotenv` for local dev, a real secrets manager (Vault, AWS Secrets Manager) in production.
4. **Use modern crypto primitives.** bcrypt / argon2 for passwords. SHA-256+ for non-credential hashing. AES-GCM, never ECB.
5. **Treat deserialisation as code execution.** Prefer JSON. Sign anything binary with `itsdangerous`.
6. **Drop `shell=True`.** Pass an arg list and you eliminate the entire shell-metacharacter class of bugs.
7. **Constrain file system access.** Use `werkzeug.secure_filename` plus a base-directory prefix check (`os.path.commonpath`).
8. **Validate outbound requests.** Block private CIDRs (`10/8`, `172.16/12`, `192.168/16`, `127/8`, `169.254/16`).
9. **Disable debug in production.** Source flags from env, default to `False`.
10. **Run a SAST tool in CI.** Bandit, Semgrep, or VulnHunter itself with `--fail-on-blocking` should gate every PR.

## 6. Remediation summary

| ID | Finding | Severity | Status |
|---|---|---|---|
| R001 | SQL injection | CRIT | ✅ FIXED |
| R002 | Command injection | CRIT | ✅ FIXED |
| R006 | Insecure pickle | CRIT | ✅ FIXED |
| R003 | XSS via render_template_string | HIGH | ✅ FIXED |
| R008 | SSRF | HIGH | ✅ FIXED |
| R009 | Path traversal | HIGH | ✅ FIXED |
| R004 | Hardcoded secret | HIGH | ✅ FIXED |
| R005 | Weak hash (MD5) | MED | ✅ FIXED |
| R007 | Open redirect | MED | ✅ FIXED |
| R010 | Flask debug mode | MED | ✅ FIXED |

**Re-scan verification.** Run `python -m vulnhunter scan fixed_app/` — the scanner reports zero critical/high issues.

## 7. Verification — how to reproduce this audit

```bash
# 1. Confirm every vulnerability is detected
python -m vulnhunter scan vulnerable_app/ --report reports/vuln.html

# 2. Confirm the fixed app is clean
python -m vulnhunter scan fixed_app/ --fail-on-blocking
echo $?   # 0 means clean

# 3. Inspect the diff between vulnerable and fixed implementations
diff -u vulnerable_app/app.py fixed_app/app.py
```

---

## Appendix A — Detection rule catalogue

| Rule | Vulnerability | Severity | CWE |
|---|---|---|---|
| R001 | SQL injection (`execute(f"...")`) | critical | CWE-89 |
| R002 | Command injection (`shell=True`, `os.system`) | critical | CWE-78 |
| R003 | XSS via `render_template_string` | high | CWE-79 |
| R004 | Hardcoded secret / API key | high | CWE-798 |
| R005 | Weak hash (MD5/SHA1) for credentials | medium | CWE-327 |
| R006 | Insecure deserialisation (pickle/yaml/marshal) | critical | CWE-502 |
| R007 | Open redirect | medium | CWE-601 |
| R008 | SSRF | high | CWE-918 |
| R009 | Path traversal in file open | high | CWE-22 |
| R010 | Flask debug mode enabled | medium | CWE-489 |

## Appendix B — Tooling

- **Custom AST scanner:** [`vulnhunter/`](vulnhunter/) — pure-function rules over `ast.parse` output
- **AI explainer:** Groq SDK against `qwen/qwen3-32b`, prompted to ground every explanation in the actual snippet (no hallucinated APIs)
- **Web UI:** [`server/`](server/) — drag-drop / paste / zip-upload Flask app at `python -m server`
- **CI integration:** `python -m vulnhunter scan src/ --no-ai --json sast.json --fail-on-blocking` returns exit code 2 on critical/high findings

## Appendix C — References

- [OWASP Top 10 (2021)](https://owasp.org/Top10/)
- [CWE Top 25 (2024)](https://cwe.mitre.org/top25/)
- [Bandit — Python security linter](https://bandit.readthedocs.io/)
- [Semgrep rule packs](https://semgrep.dev/explore)
- [Werkzeug debugger PIN bypass writeup](https://werkzeug.palletsprojects.com/en/3.0.x/debug/)
