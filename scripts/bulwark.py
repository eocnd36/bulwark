#!/usr/bin/env python3
"""Bulwark: deterministic helper for the bulwark security skills (stdlib only, Python 3.8+).

  bulwark.py init [ROOT]                    create .bulwark/reports/<UTC timestamp>/ (+ .gitignore), print its path
  bulwark.py latest [ROOT]                  print the newest report's findings.json path
  bulwark.py inventory ROOT                 stack, entry points, security controls, tools, git state
  bulwark.py scan ROOT [--changed REF] [--paths P ...] [--exclude GLOB ...] [--out FILE]
                                            rule + structural checks -> candidate JSON (NOT findings)
  bulwark.py render FINDINGS.json [--out-dir DIR]
                                            validate findings JSON, write REPORT.md + report.sarif

Candidates are leads. Only the audit skill's verification turns a candidate into a finding.
"""
import argparse
import base64
import datetime
import fnmatch
import hashlib
import json
import math
import os
import plistlib
import re
import shutil
import subprocess
import sys
# stdlib ElementTree never resolves external entities; expat>=2.4 caps entity expansion (billion laughs).
import xml.etree.ElementTree as ET

sys.dont_write_bytecode = True  # never write __pycache__ into the installed plugin folder
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rules import CODE_RULES, CONFIG_RULES, SECRET_RULES, LEGAL_RULES, CODE, SERVER, TPL, SWIFT, OBJC, KT, DART, JS  # noqa: E402

SKIP_DIRS = {".git", "node_modules", "bower_components", "vendor", "Pods", "Carthage", "build", "dist", "out",
             ".next", ".nuxt", ".svelte-kit", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache",
             ".pytest_cache", "DerivedData", ".gradle", ".idea", ".vscode", "target", "coverage", ".dart_tool",
             ".bulwark", ".terraform", "site-packages", ".expo", ".cache", "xcuserdata", ".build"}
MAX_BYTES = 1_000_000
TEST_PARTS = {"test", "tests", "__tests__", "spec", "specs", "fixtures", "fixture", "mocks", "__mocks__",
              "testdata", "e2e", "cypress", "uitests", "androidTest"}
COMMENT_PREFIXES = ("//", "#", "*", "/*", "--", "<!--")
PLACEHOLDER = re.compile(r"(?i)(example|changeme|change_me|your[_-]|xxx|placeholder|dummy|<|\$\{|\{\{|%\(|"
                         r"process\.env|os\.environ|getenv|env\(|config\.|settings\.|redacted|\*\*\*|todo|fixme|"
                         r"^(true|false|null|none|undefined)$)")
GENERIC_SECRET = re.compile(
    r"(?i)\b([\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|auth[_-]?token|"
    r"access[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|credentials?)[\w.-]*)[\"']?\]?\s*[:=]\s*"
    r"[\"']([^\"'\s]{6,})[\"']")
SECRET_CWES = {"CWE-798", "CWE-321", "CWE-522"}  # rules whose matched line may contain the credential itself
QUOTED = re.compile(r"(\\?[\"'`])([^\"'`\\]{4,})\1")
TAINT_CWES = {"CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-95", "CWE-601", "CWE-918", "CWE-939", "CWE-943", "CWE-1336"}
SANITIZER_CALL = re.compile(r"(?i)\b\w*(validat|saniti|allowlist|whitelist|allowed|isSafe|safe[A-Z_]|resolve\w*Url|escape|"
                            r"encodeURI|quote|basename|secure_filename|parseInt|Number\(|int\()\w*\s*\(")
SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
KINDS = {"vulnerability", "hardening", "legal"}
KIND_ORDER = {"vulnerability": 0, "legal": 1, "hardening": 2}
STATUSES = {"open", "fixed", "accepted-risk", "false-positive", "needs-manual"}
CONFS = {"high", "medium", "low"}
# Evidence model (independent axes: kind = what it is, evidence = how it is known, status = fix lifecycle)
EVIDENCE_TYPES = {"source_trace", "effective_config", "contract", "observed_record", "cross_artifact"}
EVIDENCE_STATUSES = {"confirmed_code", "confirmed_configuration", "confirmed_record", "needs_runtime"}
VERIFICATION_MODES = {"independent_agent", "same_model_refutation", "unavailable"}
CHECK_VERDICTS = {"fail", "pass", "needs_runtime", "not_reviewed"}
REVIEW_VERDICTS = {"pass", "rejected", "not_reviewed", "conditional"}
SCANNER_STATUSES = {"ran", "not_run", "failed"}
SOURCE_TYPES = {"statute", "enforcement_decree", "regulation", "guideline", "store_policy", "license", "case_law"}
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


# ----------------------------------------------------------------- file walking
def walk(root, excludes=(), only=None):
    if only is not None:
        for p in only:
            full = os.path.join(root, p)
            if os.path.isfile(full):
                yield full
        return
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not x.endswith((".xcassets", ".lproj", ".framework", ".xcframework"))
                         and not os.path.isfile(os.path.join(d, x, "pyvenv.cfg")))  # any-named virtualenv, but not config/env/
        for f in sorted(files):
            full = os.path.join(d, f)
            rel = os.path.relpath(full, root)
            if any(fnmatch.fnmatch(rel, g) for g in excludes):
                continue
            yield full


def read_text(path):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        # binary plist is handled separately
        return None
    return data.decode("utf-8", errors="replace")


def ext_of(path):
    base = os.path.basename(path)
    if base.startswith(".env"):
        return ".env"
    return os.path.splitext(base)[1].lower()


def is_test(rel):
    parts = set(re.split(r"[\\/]", rel.lower()))
    base = os.path.basename(rel).lower()
    return bool(parts & {p.lower() for p in TEST_PARTS}) or bool(re.search(r"(^test_|_test\.|\.test\.|\.spec\.|tests?\.swift$)", base))


def entropy(s):
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def redact(value):
    value = value.strip()
    return value[:4] + "…(" + str(len(value)) + " chars)" if len(value) > 4 else "…"


def git(root, *args):
    try:
        r = subprocess.run(["git", "-C", root] + list(args), capture_output=True, text=True, timeout=30,
                           env=dict(os.environ, GIT_TERMINAL_PROMPT="0"))
        return r.stdout if r.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def line_of(text, needle, default=1):
    idx = text.find(needle)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else default


# ----------------------------------------------------------------- inventory
STACK_MARKERS = {
    # dependency name -> label
    "express": "Express", "koa": "Koa", "fastify": "Fastify", "@nestjs/core": "NestJS", "next": "Next.js",
    "nuxt": "Nuxt", "react": "React", "react-native": "React Native", "expo": "Expo", "vue": "Vue",
    "@angular/core": "Angular", "svelte": "Svelte", "ejs": "EJS", "pug": "Pug", "handlebars": "Handlebars",
    "mongoose": "Mongoose/MongoDB", "sequelize": "Sequelize", "prisma": "Prisma", "@prisma/client": "Prisma",
    "typeorm": "TypeORM", "knex": "Knex", "pg": "PostgreSQL", "mysql2": "MySQL", "sqlite3": "SQLite",
    "better-sqlite3": "SQLite", "jsonwebtoken": "JWT", "passport": "Passport", "next-auth": "NextAuth",
    "@supabase/supabase-js": "Supabase", "firebase": "Firebase", "firebase-admin": "Firebase Admin",
    "graphql": "GraphQL", "apollo-server": "Apollo", "@apollo/server": "Apollo", "socket.io": "Socket.IO",
    "ws": "WebSocket", "multer": "Multer uploads", "openai": "OpenAI SDK", "@anthropic-ai/sdk": "Anthropic SDK",
    "langchain": "LangChain", "stripe": "Stripe", "axios": "axios",
    "flask": "Flask", "django": "Django", "fastapi": "FastAPI", "starlette": "Starlette", "sqlalchemy": "SQLAlchemy",
    "pyjwt": "JWT", "requests": "requests", "lxml": "lxml", "pyyaml": "PyYAML", "celery": "Celery",
    "anthropic": "Anthropic SDK", "boto3": "AWS SDK", "supabase": "Supabase",
}
CONTROL_MARKERS = {
    "helmet": "helmet (security headers)", "csurf": "csurf (CSRF)", "csrf-csrf": "csrf-csrf",
    "express-rate-limit": "express-rate-limit", "rate-limiter-flexible": "rate-limiter-flexible",
    "cors": "cors", "bcrypt": "bcrypt", "bcryptjs": "bcrypt", "argon2": "argon2", "scrypt": "scrypt",
    "express-validator": "express-validator", "joi": "joi", "zod": "zod", "yup": "yup", "dompurify": "DOMPurify",
    "isomorphic-dompurify": "DOMPurify", "sanitize-html": "sanitize-html", "express-session": "express-session",
    "cookie-session": "cookie-session", "hpp": "hpp", "express-mongo-sanitize": "mongo-sanitize",
    "flask-wtf": "Flask-WTF (CSRF)", "flask-limiter": "Flask-Limiter", "flask-talisman": "Flask-Talisman",
    "django-csp": "django-csp", "argon2-cffi": "argon2", "passlib": "passlib", "defusedxml": "defusedxml",
    "pydantic": "pydantic", "marshmallow": "marshmallow", "bleach": "bleach",
}
TOOLS = ["semgrep", "gitleaks", "trufflehog", "osv-scanner", "trivy", "npm", "pnpm", "yarn", "pip-audit",
         "bandit", "gosec", "govulncheck", "brakeman", "mobsfscan", "swiftlint", "detekt", "cargo-audit", "snyk"]
ROUTE_RES = [
    ("express", re.compile(r"\b(app|router|server|api|fastify|r)\.(get|post|put|patch|delete|all|use)\(\s*[\"'`]([^\"'`]+)[\"'`]")),
    ("flask", re.compile(r"@\w+\.(route|get|post|put|patch|delete)\(\s*[\"']([^\"']+)[\"']")),
    ("django", re.compile(r"\b(re_)?path\(\s*r?[\"']([^\"']*)[\"']")),
    ("spring", re.compile(r"@(Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?\"?([^\")]*)")),
    ("go", re.compile(r"\.(HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|Get|Post|Put|Delete|Patch)\(\s*\"([^\"]+)\"")),
    ("rails", re.compile(r"^\s*(get|post|put|patch|delete|resources?|match)\s+[\"':]([\w/:.-]+)")),
    ("laravel", re.compile(r"Route::(get|post|put|patch|delete|any|resource)\(\s*[\"']([^\"']+)")),
]
GUARD_RE = re.compile(r"(?i)(auth|login_required|loginrequired|requirelogin|require_login|isauthenticated|is_authenticated|"
                      r"authenticate|protect|verifytoken|verify_token|jwt|passport|session|permission|role|admin|"
                      r"preauthorize|secured|rolesallowed|authorize|guard|ensure)")


def inventory(root, market=None):
    root = os.path.abspath(root)
    langs, stack, controls, lockfiles, manifests = {}, set(), set(), [], []
    routes, mobile_entry, interesting = [], [], []
    files = 0
    tests = 0
    for full in walk(root):
        rel = os.path.relpath(full, root)
        base = os.path.basename(full)
        e = ext_of(full)
        files += 1
        if is_test(rel):
            tests += 1
        if e in CODE:
            langs[e] = langs.get(e, 0) + 1
        if base in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "uv.lock",
                    "go.sum", "Gemfile.lock", "composer.lock", "Podfile.lock", "Package.resolved", "pubspec.lock",
                    "Cargo.lock", "gradle.lockfile"):
            lockfiles.append(rel)
        if base in ("package.json", "requirements.txt", "pyproject.toml", "Pipfile", "go.mod", "Gemfile",
                    "composer.json", "pom.xml", "build.gradle", "build.gradle.kts", "Podfile", "Package.swift",
                    "pubspec.yaml", "Cargo.toml"):
            manifests.append(rel)
            text = (read_text(full) or "").lower()
            for dep, label in STACK_MARKERS.items():
                if re.search(r"[\"'\s^/]" + re.escape(dep) + r"[\"'\s=<>~!\[:@]", "\n" + text):
                    stack.add(label)
            for dep, label in CONTROL_MARKERS.items():
                if re.search(r"[\"'\s^]" + re.escape(dep) + r"[\"'\s=<>~!\[:@]", "\n" + text):
                    controls.add(label)
            if base in ("build.gradle", "build.gradle.kts") and "com.android" in text:
                stack.add("Android")
            if base in ("Podfile", "Package.swift"):
                stack.add("iOS/Swift")
            if base == "pubspec.yaml":
                stack.add("Flutter")
        if base == "AndroidManifest.xml":
            stack.add("Android")
        if base == "Info.plist" or e == ".xcodeproj":
            stack.add("iOS")
        if base in ("firebase.json", "firestore.rules", "storage.rules", "database.rules.json", "google-services.json",
                    "GoogleService-Info.plist"):
            stack.add("Firebase")
        if "supabase" in rel.split(os.sep)[:2]:
            stack.add("Supabase")
        if base.startswith("Dockerfile") or base in ("docker-compose.yml", "docker-compose.yaml", "compose.yaml"):
            stack.add("Docker")
        if rel.startswith(os.path.join(".github", "workflows")):
            stack.add("GitHub Actions")
        if e == ".tf":
            stack.add("Terraform")
        if base in ("Info.plist", "AndroidManifest.xml", "network_security_config.xml", "firestore.rules",
                    "storage.rules", "database.rules.json", "nginx.conf", ".htaccess", "web.config", "vercel.json",
                    "netlify.toml", "firebase.json", "app.json", "next.config.js", "next.config.mjs", "settings.py",
                    "PrivacyInfo.xcprivacy") or e in (".entitlements",) or base.startswith(".env"):
            interesting.append(rel)
        # Next.js / file-based API routes
        norm = rel.replace(os.sep, "/")
        if re.search(r"(^|/)(pages/api/.+|app/(.+/)?route)\.(js|ts|jsx|tsx)$", norm):
            routes.append({"file": norm, "line": 1, "framework": "next", "method": "*", "path": "/" + norm,
                           "guard_hint": False})
        if e in SERVER:
            text = read_text(full)
            if not text:
                continue
            lines = text.splitlines()
            for i, line in enumerate(lines):
                for fw, rx in ROUTE_RES:
                    m = rx.search(line)
                    if not m:
                        continue
                    if fw == "django" and e != ".py":
                        continue
                    if fw == "express" and e not in (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"):
                        continue
                    groups = m.groups()
                    path = groups[-1]
                    method = (groups[1] if fw == "express" else groups[0]) or "*"  # django's (re_)? group may be None
                    if fw == "express" and method == "use" and not path.startswith("/"):
                        continue
                    context = " ".join(lines[max(0, i - 3):i + 1]) if fw in ("flask", "spring") else line
                    guard = bool(GUARD_RE.search(context.replace(path, "")))
                    routes.append({"file": norm, "line": i + 1, "framework": fw, "method": method.upper(),
                                   "path": path, "guard_hint": guard})
                    break
        if e in (".swift", ".kt", ".java", ".m"):
            text = read_text(full) or ""
            for rx, label in ((r"open\s+url|onOpenURL|openURLContexts|continue\s+userActivity", "deep link handler"),
                              (r"WKScriptMessageHandler|addJavascriptInterface", "WebView JS bridge"),
                              (r"getIntent\(\)|intent\.(get\w*Extra|data)", "Intent input"),
                              (r"ContentProvider\b", "ContentProvider"),
                              (r"BroadcastReceiver\b", "BroadcastReceiver")):
                for m in re.finditer(rx, text):
                    mobile_entry.append({"file": norm, "line": text.count("\n", 0, m.start()) + 1, "kind": label})
                    break
    is_git = git(root, "rev-parse", "--is-inside-work-tree") is not None
    git_info: dict = {"is_repo": is_git}
    if is_git:
        git_info.update({
            "branch": (git(root, "rev-parse", "--abbrev-ref", "HEAD") or "").strip(),
            "head": (git(root, "rev-parse", "--short=12", "HEAD") or "").strip(),
            "dirty": bool((git(root, "status", "--porcelain") or "").strip()),
            "tracked_env_files": [f for f in (git(root, "ls-files") or "").splitlines()
                                  if re.search(r"(^|/)\.env(\.[\w-]+)?$", f) and not re.search(r"\.(example|sample|template|dist)$", f)],
        })
    missing_locks = []
    mbase = {os.path.basename(m) for m in manifests}
    if "package.json" in mbase and not any(os.path.basename(l) in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml") for l in lockfiles):
        missing_locks.append("npm (package.json without lockfile)")
    if mbase & {"requirements.txt", "pyproject.toml", "Pipfile"} and not any(os.path.basename(l) in ("poetry.lock", "Pipfile.lock", "uv.lock") for l in lockfiles):
        missing_locks.append("python (no lockfile; check requirements.txt pins with hashes)")
    return {
        "root": root,
        "files": files,
        "test_files": tests,
        "languages": dict(sorted(langs.items(), key=lambda kv: -kv[1])),
        "stack": sorted(stack),
        "security_controls_detected": sorted(controls),
        "manifests": manifests,
        "lockfiles": lockfiles,
        "missing_lockfiles": missing_locks,
        "routes": routes[:400],
        "routes_total": len(routes),
        "mobile_entry_points": mobile_entry[:200],
        "security_relevant_files": interesting,
        "tools_available": {t: bool(shutil.which(t)) for t in TOOLS},
        "jurisdiction": jurisdiction(root, market=market),
        "git": git_info,
    }


# ----------------------------------------------------------------- scanning
def cand(rule, rel, line, snippet, **extra):
    c = {"rule": rule["id"], "title": rule["title"], "kind": rule["kind"], "severity": rule["sev"],
         "confidence": rule["conf"], "cwe": rule["cwe"], "std": rule["std"], "file": rel, "line": line,
         "snippet": scrub(snippet).strip()[:240], "in_test": is_test(rel)}
    if rule.get("juris"):
        c["jurisdictions"] = rule["juris"]
    if rule.get("hint"):
        c["hint"] = rule["hint"]
    c.update(extra)
    return c


def mk(id, title, sev, conf, cwe, std, kind="vulnerability", hint="", juris=None):
    return {"id": id, "title": title, "sev": sev, "conf": conf, "cwe": cwe, "std": std, "kind": kind, "hint": hint,
            "juris": juris}


import structured  # noqa: E402  (configuration values, notice-vs-collection, license inventories)
structured.init_rules(mk)


def jwt_role(token):
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload))
        return data.get("role"), data
    except Exception:
        return None, None


JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")


def _redact_match(m):
    v = m.group(1) if m.groups() and m.group(1) else m.group(0)
    return m.group(0).replace(v, redact(v))


def scrub(snippet):
    """Redact every known-format secret, JWT and quoted credential-like value in any candidate's snippet
    (a line flagged by a non-secret rule can still carry a key)."""
    if len(snippet) > 4000:
        snippet = snippet[:4000]
    for r in SECRET_RULES:
        if r["id"] != "secret-private-key":
            snippet = r["re"].sub(_redact_match, snippet)
    snippet = JWT_RE.sub(lambda m: redact(m.group(0)), snippet)
    return GENERIC_SECRET.sub(lambda m: m.group(0) if "…" in m.group(2) or PLACEHOLDER.search(m.group(2))
                              else m.group(0).replace(m.group(2), redact(m.group(2))), snippet)


def scan_secrets(rel, text, out):
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            line = line[:4000]
        for rule in SECRET_RULES:
            for m in rule["re"].finditer(line):
                val = m.group(1) if m.groups() else m.group(0)
                if rule["id"] != "secret-private-key" and PLACEHOLDER.search(val):
                    continue
                out.append(cand(rule, rel, i, line.replace(val, redact(val)),
                                secret_fingerprint=hashlib.sha256(val.encode()).hexdigest()[:12]))
        for m in JWT_RE.finditer(line):
            tok = m.group(0)
            role, data = jwt_role(tok)
            if data is None:
                continue
            if role == "service_role":
                r = mk("secret-supabase-service-role", "Supabase service_role key (bypasses all RLS)", "critical", "high",
                       "CWE-798", "A01:2025", hint="Never ship to clients or commit. Rotate the JWT secret / key in Supabase now.")
            elif role == "anon":
                r = mk("secret-supabase-anon", "Supabase anon key (public by design)", "info", "high", "CWE-798", "A01:2025",
                       kind="review", hint="Public by design: security depends entirely on RLS policies — audit them.")
            else:
                r = mk("secret-jwt-literal", "Hard-coded JWT", "medium", "low", "CWE-798", "A07:2025", kind="review",
                       hint="Check whether it is a long-lived credential (exp claim) or a harmless test fixture.")
            out.append(cand(r, rel, i, line.replace(tok, redact(tok)), jwt_claims={k: data[k] for k in ("role", "iss", "exp", "sub") if k in data}))


def scan_generic_secrets(rel, text, out):
    rule = mk("secret-generic", "Hard-coded credential-like value", "high", "medium", "CWE-798", "A04:2025",
              hint="Move to env/secret manager; rotate if it was ever real. Low-entropy values may be weak defaults.")
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000:
            continue
        for m in GENERIC_SECRET.finditer(line):
            name, val = m.group(1), m.group(2)
            # a specific secret rule (or the JWT decoder) already owns this value
            if JWT_RE.search(val) or any(r["re"].search(val) for r in SECRET_RULES):
                continue
            if PLACEHOLDER.search(val) or re.fullmatch(r"[\w.-]*\(.*|[A-Z_]+|\w+\.\w+(\.\w+)*", val) and not re.search(r"\d", val):
                continue
            if len(set(val)) < 4 or entropy(val) < 2.5:
                continue
            if re.search(r"(?i)(placeholder|label|hint|message|field|input|type|name|regex|pattern|format|url|path)$", name):
                continue
            out.append(cand(rule, rel, i, line.replace(val, redact(val)), secret_fingerprint=hashlib.sha256(val.encode()).hexdigest()[:12]))


def scan_rules(rel, base, e, text, rules, out):
    lines = text.splitlines()
    for rule in rules:
        if rule["exts"] is not None and e not in rule["exts"]:
            if not (rule["names"] and any(fnmatch.fnmatch(base, n) for n in rule["names"])):
                continue
        elif rule["names"] and not any(fnmatch.fnmatch(base, n) for n in rule["names"]):
            continue
        if rule["skip_if"] and rule["skip_if"].search(text):
            continue
        for i, line in enumerate(lines, 1):
            if len(line) > 2000:
                continue
            if line.lstrip().startswith(COMMENT_PREFIXES) and not line.lstrip().startswith("#{"):
                continue
            if rule.get("once_per_file") and any(c["rule"] == rule["id"] and c["file"] == rel for c in out[-50:]):
                break
            if rule["re"].search(line) and not (rule.get("line_unless") and rule["line_unless"].search(line)):
                if rule["cwe"] in SECRET_CWES:
                    line = QUOTED.sub(lambda m: m.group(1) + redact(m.group(2)) + m.group(1), line)
                c = cand(rule, rel, i, line)
                if rule["cwe"] in TAINT_CWES and SANITIZER_CALL.search(line):
                    # line-level only: we can't see what the helper does, so keep the lead but say so
                    c["confidence"] = "low"
                    c["sanitizer_on_line"] = True
                    c["hint"] = ("A validation/sanitizer call is on this line; read it before reporting. " + c.get("hint", "")).strip()
                out.append(c)


# --- structural checks --------------------------------------------------------
def check_plist(rel, full, out):
    try:
        with open(full, "rb") as fh:
            raw = fh.read()
        pl = plistlib.loads(raw)
    except Exception:
        return
    if not isinstance(pl, dict):
        return
    text = raw.decode("utf-8", errors="replace")
    ats = pl.get("NSAppTransportSecurity") or {}
    if ats.get("NSAllowsArbitraryLoads") is True:
        out.append(cand(mk("ios-ats-disabled", "App Transport Security disabled (NSAllowsArbitraryLoads)", "medium", "high",
                           "CWE-319", "MASVS-NETWORK", hint="Remove; add narrowly scoped NSExceptionDomains only if a legacy host truly needs it."),
                        rel, line_of(text, "NSAllowsArbitraryLoads"), "NSAllowsArbitraryLoads = true"))
    if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
        out.append(cand(mk("ios-ats-webcontent", "ATS disabled for web content", "low", "high", "CWE-319", "MASVS-NETWORK", "hardening"),
                        rel, line_of(text, "NSAllowsArbitraryLoadsInWebContent"), "NSAllowsArbitraryLoadsInWebContent = true"))
    for dom, cfg in (ats.get("NSExceptionDomains") or {}).items():
        if isinstance(cfg, dict) and cfg.get("NSExceptionAllowsInsecureHTTPLoads"):
            out.append(cand(mk("ios-ats-exception", "ATS cleartext exception for a domain", "low", "high", "CWE-319", "MASVS-NETWORK", "hardening"),
                            rel, line_of(text, dom), "NSExceptionAllowsInsecureHTTPLoads for " + dom))
    for t in pl.get("CFBundleURLTypes") or []:
        for s in (t or {}).get("CFBundleURLSchemes") or []:
            out.append(cand(mk("ios-url-scheme", "Custom URL scheme (deep link entry point; hijackable by other apps)", "info", "high",
                               "CWE-939", "MASVS-PLATFORM", "entrypoint",
                               "Never pass secrets/OAuth codes via custom schemes (use Universal Links + PKCE); validate every parameter."),
                            rel, line_of(text, s), "scheme " + s + "://"))
    if pl.get("UIFileSharingEnabled") is True or pl.get("LSSupportsOpeningDocumentsInPlace") is True:
        out.append(cand(mk("ios-file-sharing", "Documents directory exposed via Files/iTunes sharing", "low", "high", "CWE-200",
                           "MASVS-STORAGE", "hardening", "Make sure no tokens/DBs live in Documents."),
                        rel, line_of(text, "UIFileSharingEnabled"), "UIFileSharingEnabled/LSSupportsOpeningDocumentsInPlace = true"))


ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def check_manifest(rel, full, root, out):
    text = read_text(full) or ""
    try:
        tree = ET.fromstring(text)
    except ET.ParseError:
        return
    app = tree.find("application")
    if app is None:
        return
    a = lambda el, k: el.get(ANDROID_NS + k)  # noqa: E731
    if a(app, "debuggable") == "true":
        out.append(cand(mk("android-debuggable", "android:debuggable=true", "high", "high", "CWE-489", "MASVS-RESILIENCE",
                           hint="Debuggable apps let anyone attach a debugger and run-as to read app data."),
                        rel, line_of(text, "android:debuggable"), 'android:debuggable="true"'))
    if a(app, "allowBackup") != "false":
        out.append(cand(mk("android-allow-backup", "App data included in backups (allowBackup not false)", "low", "high", "CWE-530",
                           "MASVS-STORAGE", "hardening",
                           "Set allowBackup=false or exclude secrets via dataExtractionRules/fullBackupContent."),
                        rel, line_of(text, "android:allowBackup", line_of(text, "<application")), "android:allowBackup=" + str(a(app, "allowBackup"))))
    if a(app, "usesCleartextTraffic") == "true":
        out.append(cand(mk("android-cleartext", "Cleartext HTTP allowed app-wide", "medium", "high", "CWE-319", "MASVS-NETWORK"),
                        rel, line_of(text, "usesCleartextTraffic"), 'android:usesCleartextTraffic="true"'))
    nsc = a(app, "networkSecurityConfig")
    if nsc and nsc.startswith("@xml/"):
        resdir = os.path.join(os.path.dirname(full), "res", "xml", nsc[5:] + ".xml")
        if os.path.isfile(resdir):
            check_nsc(os.path.relpath(resdir, root), resdir, out)
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for el in app.iter(tag):
            name = a(el, "name") or "?"
            exported = a(el, "exported")
            has_filter = el.find("intent-filter") is not None
            if exported == "true" or (exported is None and has_filter and tag != "provider"):
                is_launcher = any(c.get(ANDROID_NS + "name") == "android.intent.category.LAUNCHER" for c in el.iter("category"))
                if is_launcher and tag == "activity" and not a(el, "permission"):
                    pass
                elif not a(el, "permission") and not (tag == "provider" and (a(el, "readPermission") or a(el, "writePermission"))):
                    sev = "high" if tag == "provider" else "medium"
                    out.append(cand(mk("android-exported-component", "Exported " + tag + " without permission", sev, "medium",
                                       "CWE-926", "MASVS-PLATFORM", "entrypoint",
                                       "Any app can invoke it: check what it does with Intent extras/URIs, or set exported=false / a signature permission."),
                                    rel, line_of(text, name), tag + " " + name + " exported=" + str(exported)))
            if tag == "provider" and a(el, "grantUriPermissions") == "true":
                out.append(cand(mk("android-provider-grant", "ContentProvider grantUriPermissions (check paths)", "low", "low", "CWE-926",
                                   "MASVS-PLATFORM", "review"), rel, line_of(text, name), "provider " + name + " grantUriPermissions"))
            for data in el.iter("data"):
                scheme = data.get(ANDROID_NS + "scheme")
                if not scheme:
                    continue
                filt_auto = any(f.get(ANDROID_NS + "autoVerify") == "true" for f in el.iter("intent-filter"))
                if scheme in ("http", "https") and not filt_auto:
                    out.append(cand(mk("android-applink-unverified", "http(s) deep link without autoVerify (hijackable)", "low", "high",
                                       "CWE-939", "MASVS-PLATFORM", "hardening"), rel, line_of(text, name), name + " scheme " + scheme))
                elif scheme not in ("http", "https"):
                    out.append(cand(mk("android-custom-scheme", "Custom URL scheme deep link (entry point)", "info", "high", "CWE-939",
                                       "MASVS-PLATFORM", "entrypoint", "Validate every parameter; confirm state-changing actions with the user."),
                                    rel, line_of(text, name), name + " scheme " + scheme + "://"))


def check_nsc(rel, full, out):
    text = read_text(full) or ""
    try:
        tree = ET.fromstring(text)
    except ET.ParseError:
        return
    for tag in ("base-config", "domain-config"):
        for el in tree.iter(tag):
            if el.get("cleartextTrafficPermitted") == "true":
                out.append(cand(mk("android-nsc-cleartext", "Network security config permits cleartext", "medium", "high", "CWE-319",
                                   "MASVS-NETWORK"), rel, line_of(text, "cleartextTrafficPermitted"), tag + " cleartextTrafficPermitted=true"))
            for c in el.iter("certificates"):
                if c.get("src") == "user":
                    out.append(cand(mk("android-nsc-user-ca", "User-installed CAs trusted outside debug-overrides", "medium", "high",
                                       "CWE-295", "MASVS-NETWORK", hint="Allows MITM with any user-added CA; keep it only in <debug-overrides>."),
                                    rel, line_of(text, 'src="user"'), tag + ' trusts certificates src="user"'))
            for c in el.iter("certificates"):
                if c.get("overridePins") == "true":
                    out.append(cand(mk("android-nsc-override-pins", "Certificate pins can be overridden", "low", "high", "CWE-295",
                                       "MASVS-NETWORK", "hardening"), rel, line_of(text, "overridePins"), "overridePins=true"))


def check_firebase_rules(rel, text, out):
    # statements can span lines: match on comment-stripped text, report the statement's first line
    clean = re.sub(r"//[^\n]*", lambda m: " " * len(m.group(0)), text)
    for m in re.finditer(r"\ballow\s+([\w,\s]+?)\s*(;|:\s*if\s+true\s*;?)", clean):
        out.append(cand(mk("firebase-open-rules", "Firebase rules allow anyone to read/write", "critical", "high", "CWE-284",
                           "A01:2025", hint="Require request.auth and ownership: request.auth.uid == resource.data.ownerId"),
                        rel, clean.count("\n", 0, m.start()) + 1, " ".join(m.group(0).split())))
    # `if request.auth != null;` as the whole condition (the statement may span lines; an `&&` clause means it doesn't)
    for m in re.finditer(r"\ballow\s+[\w,\s]+?:\s*if\s+request\.auth\s*!=\s*null\s*(;|\})", clean):
        out.append(cand(mk("firebase-any-user", "Firebase rule grants every signed-in user (no ownership check)", "high", "medium",
                           "CWE-639", "A01:2025", hint="Anyone can sign up (incl. anonymous auth) - add per-document ownership checks."),
                        rel, clean.count("\n", 0, m.start()) + 1, " ".join(m.group(0).split())))
    lines = text.splitlines()
    for i, line in enumerate(lines, 1):
        s = line.strip()
        if s.startswith("//"):
            continue
        if re.search(r"allow\s+[\w,\s]+:\s*if\s+true\s*;?", s):
            continue  # reported above
        if re.search(r"[\"']\.(read|write)[\"']\s*:\s*(true|[\"']true[\"'])", s):
            out.append(cand(mk("firebase-open-rules", "Firebase rules allow anyone to read/write", "critical", "high", "CWE-284",
                               "A01:2025", hint="Require request.auth and ownership: request.auth.uid == resource.data.ownerId"), rel, i, s))
        elif re.search(r"request\.time\s*<\s*timestamp\.date\(", s):
            out.append(cand(mk("firebase-test-mode", "Firebase test-mode rules (open until a date)", "critical", "high", "CWE-284", "A01:2025"), rel, i, s))



def check_sql_rls(sql_files, out, supabase):
    created, rls, open_policies = {}, set(), []
    for rel, text in sql_files:
        for m in re.finditer(r"(?i)create\s+table\s+(?:if\s+not\s+exists\s+)?([\w.\"]+)", text):
            name = m.group(1).replace('"', "").lower()
            schema, _, tbl = name.rpartition(".")
            if schema in ("", "public"):
                created.setdefault(tbl, (rel, text.count("\n", 0, m.start()) + 1))
        for m in re.finditer(r"(?i)alter\s+table\s+(?:only\s+)?([\w.\"]+)\s+enable\s+row\s+level\s+security", text):
            rls.add(m.group(1).replace('"', "").lower().rpartition(".")[2])
        for m in re.finditer(r"(?is)create\s+policy\s+.{0,200}?\busing\s*\(\s*true\s*\)", text):
            open_policies.append((rel, text.count("\n", 0, m.start()) + 1, m.group(0)[:120]))
    if not supabase:
        return
    for tbl, (rel, line) in created.items():
        if tbl not in rls:
            out.append(cand(mk("supabase-no-rls", "Table in public schema without Row Level Security", "critical", "high", "CWE-284",
                               "A01:2025", hint="With Supabase the anon key can read/write it via PostgREST. ENABLE RLS + per-user policies."),
                            rel, line, "create table " + tbl))
    for rel, line, snip in open_policies:
        out.append(cand(mk("supabase-open-policy", "RLS policy USING (true)", "high", "medium", "CWE-284", "A01:2025"),
                        rel, line, " ".join(snip.split())))


def check_dockerfile(rel, text, out):
    lines = text.splitlines()
    users = [l for l in lines if re.match(r"\s*USER\s+", l)]
    if not users or re.match(r"\s*USER\s+(root|0)\s*$", users[-1]):
        out.append(cand(mk("docker-root", "Container runs as root (no non-root USER)", "low", "high", "CWE-250", "A02:2025", "hardening"),
                        rel, 1, users[-1] if users else "(no USER instruction)"))
    for i, l in enumerate(lines, 1):
        if re.match(r"(?i)\s*(ENV|ARG)\s+\w*(PASSWORD|SECRET|TOKEN|API_?KEY|PRIVATE)\w*[=\s]+\S+", l) and not re.search(r"\$\{?\w", l.split(None, 2)[-1]):
            out.append(cand(mk("docker-secret-env", "Secret baked into image layer (ENV/ARG)", "high", "high", "CWE-798", "A04:2025",
                               hint="Use runtime env / BuildKit --secret; ENV/ARG values persist in image history."),
                            rel, i, re.sub(r"(?i)^(\s*(?:ENV|ARG)\s+\w*(?:PASSWORD|SECRET|TOKEN|API_?KEY|PRIVATE)\w*[=\s]+)(\"[^\"]*\"|'[^']*'|\S+)",
                                           lambda m: m.group(1) + redact(m.group(2)), l)))
        if re.match(r"(?i)\s*FROM\s+[^\s:@]+(:latest)?(\s|$)", l) and "@sha256" not in l and not re.match(r"(?i)\s*FROM\s+scratch", l):
            out.append(cand(mk("docker-unpinned-base", "Base image not pinned (tag/digest)", "low", "high", "CWE-1357", "A03:2025", "hardening"),
                            rel, i, l))
        if re.search(r"(curl|wget)[^|]*\|\s*(ba)?sh", l):
            out.append(cand(mk("docker-curl-pipe-sh", "Remote script piped to shell during build", "medium", "medium", "CWE-494", "A08:2025"),
                            rel, i, l))


GHA_UNTRUSTED = re.compile(r"\$\{\{\s*(github\.event\.(issue\.(title|body)|pull_request\.(title|body|head\.ref|head\.label|head\.repo\.default_branch)|"
                           r"comment\.body|review\.body|review_comment\.body|pages\.[^}]*\.page_name|commits\.[^}]*\.(message|author\.(email|name))|"
                           r"head_commit\.(message|author\.(email|name))|discussion\.(title|body)|workflow_run\.head_branch)|github\.head_ref)\s*\}\}")


def check_workflow(rel, text, out):
    lines = text.splitlines()
    prt = re.search(r"(?m)^\s*(on:.*pull_request_target|pull_request_target\s*:|-\s*pull_request_target)", text)
    in_script, script_indent = False, 0
    for i, l in enumerate(lines, 1):
        indent = len(l) - len(l.lstrip())
        m_run = re.match(r"\s*(-\s+)?(run|script):\s*(.*)$", l)
        if m_run:
            in_script, script_indent = True, indent
            inline = m_run.group(3).strip()
            single_line = inline not in ("", "|", ">", "|-", ">-", "|+", ">+")
        elif in_script and l.strip() and indent <= script_indent:
            in_script = False
        if prt and re.search(r"ref:\s*\$\{\{\s*(github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref)", l):
            out.append(cand(mk("gha-pwn-request", "pull_request_target checks out untrusted PR code", "critical", "high", "CWE-829", "A08:2025",
                               hint="Attacker PR code runs with secrets/write token. Use pull_request, or never build the checked-out head."),
                            rel, i, l))
        # only shell/JS bodies are injectable; `env:` / `with:` mappings are the safe pattern
        if GHA_UNTRUSTED.search(l) and in_script:
            out.append(cand(mk("gha-script-injection", "Untrusted event data interpolated into a workflow", "high", "high", "CWE-78", "A08:2025",
                               hint="Pass via env: VAR: ${{ ... }} and use \"$VAR\" in the script."),
                            rel, i, l))
        if re.search(r"^\s*permissions:\s*write-all", l):
            out.append(cand(mk("gha-write-all", "Workflow token has write-all permissions", "medium", "high", "CWE-250", "A02:2025", "hardening"),
                            rel, i, l))
        if m_run and single_line:
            in_script = False
        m = re.search(r"uses:\s*([\w.-]+/[\w./-]+)@([\w.-]+)", l)
        if m and not re.fullmatch(r"[0-9a-f]{40}", m.group(2)) and not m.group(1).startswith(("actions/", "github/")):
            out.append(cand(mk("gha-unpinned-action", "Third-party action not pinned to a commit SHA", "low", "high", "CWE-1357",
                               "A03:2025", "hardening"), rel, i, l))
    if not re.search(r"(?m)^permissions:", text):
        out.append(cand(mk("gha-no-permissions", "No top-level permissions block (token may default to write)", "low", "medium", "CWE-250",
                           "A02:2025", "hardening"), rel, 1, "(no permissions:)"))


# --- jurisdiction signals ------------------------------------------------------
# Which markets does the product serve? Signals come from what users see and pay with, never from the developer's
# own language in comments or docs (a Korean team can ship an English-only US app). Each (jurisdiction, kind)
# counts once; hosting region is weak (where servers are is not where users are).
COVERED = ("KR", "EU", "UK", "US", "US-CA")  # jurisdictions references/legal.md has checks for
JURIS_THRESHOLD = 3
SIGNAL_EXTS = TPL | JS | SWIFT | OBJC | KT | DART | SERVER | {".strings", ".stringsdict", ".xml", ".json", ".yml", ".yaml",
                                                             ".properties", ".arb", ".po", ".env", ".toml", ".tf", ".plist"}
_S = [
    ("KR", "ui-language", 2, r"lang\s*=\s*[\"']ko\b|\bko[-_]KR\b|toLocaleString\(\s*['\"]ko"),
    ("KR", "ui-text", 2, r"[\"'>`][^\"'<>`\n]*[가-힣]{2,}"),
    ("KR", "currency", 2, r"\bKRW\b|₩|\d[\d,]*\s?원(?![가-힣])"),
    ("KR", "legal-text", 3, r"개인정보\s?처리\s?방침|개인정보\s?보호법|전자상거래법|통신판매업|사업자\s?등록\s?번호|정보통신망법"),
    ("KR", "payment-login-sdk", 2, r"(?i)tosspayments|iamport|portone|nicepay|kakaopay|inicis|com\.kakao\.sdk|kakao_?login|naver_?login|com\.navercorp"),
    ("KR", "domain-phone", 2, r"\.co\.kr\b|\.kr[/'\"]|\+82[\s-]?\d|\b01[016789]-\d{3,4}-\d{4}\b"),
    ("KR", "data-collected", 2, r"주민\s?(?:등록)?\s?번호|본인\s?인증|휴대폰\s?인증|\bjumin\b"),
    ("KR", "hosting-region", 1, r"ap-northeast-2|asia-northeast3|\bicn1\b|koreacentral|koreasouth"),
    ("EU", "ui-language", 2, r"lang\s*=\s*[\"'](?:de|fr|es|it|nl|pl|pt|sv|da|fi|cs|el|hu|ro|sk|sl|hr|bg|lt|lv|et|ga|mt)\b"
                            r"|\b(?:de[-_]DE|de[-_]AT|fr[-_]FR|fr[-_]BE|es[-_]ES|it[-_]IT|nl[-_]NL|pl[-_]PL|pt[-_]PT|sv[-_]SE)\b"),
    ("EU", "ui-text", 2, r"\b(?:Datenschutz\w*|Impressum|Akzeptieren|Ablehnen|Einwilligung|Registrieren|Mentions légales|Accepter|Refuser|Privacidad|Aceptar|Rechazar)\b"),
    ("EU", "currency", 2, r"\bEUR\b|€"),
    ("EU", "legal-text", 3, r"\bGDPR\b|\bDSGVO\b|\bRGPD\b|Datenschutzerklärung|ePrivacy|2016/679"),
    ("EU", "domain-phone", 2, r"\.(?:de|fr|eu|es|it|nl|at|be|ie|pl|se|dk|fi|pt)(?:/|['\"])|\+(?:49|33|34|39|31|43|32|353|48|46|45|358|351)[\s-]?\d"),
    ("EU", "data-collected", 1, r"(?i)\b(?:iban|vat_?(?:id|number)|ust_?id)\b"),
    ("EU", "hosting-region", 1, r"\beu-(?:west-[13]|central-[12]|north-1|south-[12])\b|\beurope-(?:west[134569]|north1|central2|southwest1)\b"
                                r"|\b(?:fra1|cdg1|dub1|arn1)\b|westeurope|northeurope|germanywestcentral|francecentral"),
    ("UK", "ui-language", 2, r"\ben[-_]GB\b"),
    ("UK", "currency", 2, r"£|\bGBP\b"),
    ("UK", "legal-text", 3, r"UK GDPR|Data Protection Act 2018|\bPECR\b"),
    ("UK", "domain-phone", 2, r"\.co\.uk\b|\.uk[/'\"]|\+44[\s-]?\d"),
    ("UK", "hosting-region", 1, r"\beu-west-2\b|\beurope-west2\b|\blhr1\b|uksouth|ukwest"),
    ("US", "ui-language", 1, r"\ben[-_]US\b"),
    ("US", "currency", 2, r"\bUSD\b|\$\d+\.\d{2}\b|(?i:currency(?:Code)?\s*[:=]\s*['\"]usd['\"])"),
    ("US", "legal-text", 3, r"\bCOPPA\b|CAN-SPAM|\bHIPAA\b"),
    ("US-CA", "legal-text", 3, r"\bCCPA\b|\bCPRA\b|Do Not Sell|California Consumer Privacy"),
    ("US", "domain-phone", 1, r"\+1[\s-]?\(?\d{3}\)?[\s-]?\d{3}-\d{4}"),
    ("US", "data-collected", 1, r"(?i)\bssn\b|social_?security|\bzip_?code\b"),
    ("US", "hosting-region", 1, r"\bus-(?:east|west)-[12]\b|\bus-central1\b|\bus-east[14]\b|\b(?:iad1|sfo1|cle1|pdx1)\b|\beastus2?\b|\bwestus[23]?\b"),
    ("JP", "ui-language", 2, r"lang\s*=\s*[\"']ja\b|\bja[-_]JP\b"),
    ("JP", "ui-text", 2, r"[ぁ-んァ-ヶ]{2,}"),
    ("JP", "currency", 2, r"\bJPY\b|￥|\d円"),
    ("JP", "legal-text", 3, r"個人情報保護法|特定商取引法"),
    ("JP", "hosting-region", 1, r"ap-northeast-1|asia-northeast1|\bhnd1\b|japaneast"),
    ("CN", "ui-language", 2, r"\bzh[-_](?:CN|Hans)\b"),
    ("CN", "currency", 2, r"\bCNY\b|\bRMB\b"),
    ("CN", "legal-text", 3, r"个人信息保护法"),
]
JURIS_SIGNALS = [(j, k, w, re.compile(rx)) for j, k, w, rx in _S]
STORE_LISTING_APPLE = re.compile(r"apps\.apple\.com/[\w-]*/?app/|itms-apps://|itunes\.apple\.com/app/")
STORE_LISTING_PLAY = re.compile(r"play\.google\.com/store/apps/details\?id=|market://details\?id=")
DEV_STRING = re.compile(r"\bthrow\b|\braise\b|\b\w*(?:Error|Exception)\(|console\.|\blog(?:ger)?\.\w+\(|\bLog\.[a-z]\(|\bprint(?:ln)?\(|\bNSLog\(|\bassert|\bfatalError\(")
JURIS_PATH = [
    ("KR", "ui-language", 2, re.compile(r"(^|/)(values-ko(-rKR)?|ko\.lproj|ko-KR|ko_KR|locales?/ko|fastlane/metadata/(android/)?ko(-KR)?)(/|\.|$)")),
    ("EU", "ui-language", 2, re.compile(r"(^|/)(values-(de|fr|es|it|nl|pl|pt|sv|da|fi)|(de|fr|es|it|nl|pl|pt|sv|da|fi)\.lproj|locales?/(de|fr|es|it|nl))(/|\.|$)")),
    ("JP", "ui-language", 2, re.compile(r"(^|/)(values-ja|ja\.lproj|locales?/ja)(/|\.|$)")),
    ("UK", "ui-language", 2, re.compile(r"(^|/)(values-en-rGB|en-GB\.lproj|locales?/en-GB)(/|\.|$)")),
]
LANG_REGION = {"ko": "KR", "ja": "JP", "de": "EU", "fr": "EU", "es": "EU", "it": "EU", "nl": "EU", "en-GB": "UK", "en_GB": "UK"}


MARKET_CODE = re.compile(r"^[A-Z]{2}(?:-[A-Z]{2})?$")
PLATFORMS = {"APPLE", "GOOGLE-PLAY"}


def parse_market(value):
    """--market KR,EU -> ["EU", "KR"]; raises ValueError on a malformed code."""
    codes = sorted({c.strip().upper() for c in (value or "").split(",") if c.strip()})
    bad = [c for c in codes if not MARKET_CODE.match(c)]
    if bad or not codes:
        raise ValueError("--market takes comma-separated codes such as KR, EU, US, US-CA, JP (got %r)" % value)
    return codes


def jurisdiction(root, excludes=(), market=None):
    """Decide the markets the service is published in (references/legal.md §1). Only their law is applied.

    market: codes the user specified (overrides the signals, which are still listed)."""
    root = os.path.abspath(root)
    signals, seen, platforms, listed = [], set(), set(), set()
    for full in walk(root, excludes):
        rel = os.path.relpath(full, root).replace(os.sep, "/")
        base = os.path.basename(full)
        e = ext_of(full)
        if e == ".swift" or base == "Info.plist" or e == ".xcprivacy":
            platforms.add("APPLE")
        if base == "AndroidManifest.xml":
            platforms.add("GOOGLE-PLAY")
        if re.search(r"(^|/)fastlane/metadata/android(/|$)", rel):
            listed.add("GOOGLE-PLAY")
        elif re.search(r"(^|/)fastlane/metadata(/|$)", rel):
            listed.add("APPLE")
        for j, k, w, rx in JURIS_PATH:
            if (j, k) not in seen and rx.search(rel):
                seen.add((j, k))
                signals.append({"jurisdiction": j, "kind": k, "weight": w, "evidence": rel})
        if base == "Info.plist":
            try:
                with open(full, "rb") as fh:
                    pl = plistlib.load(fh)
                for loc in [pl.get("CFBundleDevelopmentRegion")] + list(pl.get("CFBundleLocalizations") or []):
                    j = LANG_REGION.get(str(loc or ""))
                    if j and (j, "store-config") not in seen:
                        seen.add((j, "store-config"))
                        signals.append({"jurisdiction": j, "kind": "store-config", "weight": 2,
                                        "evidence": "%s: CFBundle localization %s" % (rel, loc)})
            except Exception:
                pass
        if e not in SIGNAL_EXTS or is_test(rel):
            continue
        text = read_text(full)
        if not text:
            continue
        for i, line in enumerate(text.splitlines()[:5000], 1):
            if len(line) > 2000 or line.lstrip().startswith(COMMENT_PREFIXES):
                continue
            dev_line = DEV_STRING.search(line)  # errors/logs are the developer's language, not the user's
            if STORE_LISTING_APPLE.search(line):
                listed.add("APPLE")
            if STORE_LISTING_PLAY.search(line):
                listed.add("GOOGLE-PLAY")
            for j, k, w, rx in JURIS_SIGNALS:
                if dev_line and k == "ui-text":
                    continue
                if (j, k) in seen:
                    continue
                m = rx.search(line)
                if m:
                    seen.add((j, k))
                    signals.append({"jurisdiction": j, "kind": k, "weight": w,
                                    "evidence": "%s:%d %s" % (rel, i, scrub(line).strip()[:100])})
    scores = {}
    for s_ in signals:
        scores[s_["jurisdiction"]] = scores.get(s_["jurisdiction"], 0) + s_["weight"]
    markets = set(market) if market else {j for j, v in scores.items() if v >= JURIS_THRESHOLD}
    if markets & {"US", "US-CA"}:
        markets |= {"US", "US-CA"}  # CCPA reaches California residents of a US-facing service; its thresholds still apply
    applied = sorted(markets & set(COVERED))
    not_covered = sorted(markets - set(COVERED))
    decision = "specified" if market else ("determined" if markets else "undetermined")
    note = {"specified": "Markets given by the user; only their law is applied.",
            "determined": "Published markets from signals (score >= %d); only their law is applied. Confirm against the "
                          "product's real audience, or rerun with --market." % JURIS_THRESHOLD,
            "undetermined": "No market reached the threshold: no country's law is applied, only store policies. Ask the "
                            "user for the markets, or rerun with --market CODE[,CODE]."}[decision]
    return {"decision": decision, "markets": sorted(markets), "applied": applied, "not_covered": not_covered,
            "platforms": sorted(platforms),
            # app code alone doesn't prove the app ships in that store: findings stay conditional until a listing is known
            "platform_evidence": {p: ("store-listing" if p in listed else "code") for p in sorted(platforms)}, "scores": dict(sorted(scores.items())), "threshold": JURIS_THRESHOLD,
            "signals": sorted(signals, key=lambda s_: (s_["jurisdiction"], -s_["weight"])), "note": note}


# --- project-level legal checks ---------------------------------------------------
LG = {k: re.compile(v) for k, v in {
    "password": r"(?i)type\s*=\s*[\"']?password|SecureField|PasswordVisualTransformation|textPassword|obscureText\s*:\s*true|secureTextEntry",
    # the form itself creates the account (a login page that merely links to /signup does not)
    "signup_action": r"(?i)action\s*=\s*[\"'][^\"']*(?:register|sign-?up|join)|createUserWithEmailAndPassword|auth\(\)?\.signUp|\bsignUp\(|\bcreateUser\("
                     r"|\b(?:handle|on)(?:Register|SignUp)\b|fetch\(\s*[\"'`][^\"'`]*(?:register|sign-?up)",
    "consent_ui": r"(?i)terms|privacy|agree|consent|약관|개인정보|동의|Datenschutz|Einwilligung|\bAGB\b|confidentialit",
    "acct_create": r"(?i)createUserWithEmailAndPassword|auth\.signUp|\bsignUp\(|\bcreateUser\(|(?<!href=)['\"]/(?:api/)?(?:auth/)?(?:register|signup)['\"/]|def\s+(?:register|signup)\b",
    "acct_delete": r"(?i)delete_?account|delete_?user\b|deleteUser|deleteMe\b|auth\.admin\.deleteUser|currentUser\??\.delete\(|\buser\.delete\(|>\s*(?:회원\s?)?탈퇴(?:하기)?\s*<|탈퇴하기|/withdraw\b"
                   r"|close_?account|/account/delete|\.delete\(\s*['\"]/(?:api/)?(?:me|account|users?/me)['\"]|Konto löschen",
    "privacy_link": r"(?i)privacy[-_ ]?policy|/privacy\b|개인정보\s?처리\s?방침|Datenschutzerkl|politique de confidentialit",
    "commerce": r"(?i)/checkout\b|\bcheckout\(|/cart\b|/orders?\b|paymentIntents|결제|장바구니|주문하기",
    "bizinfo": r"사업자\s?등록\s?번호|통신판매업\s?신고|(?i:business registration (?:no|number))",
    "req_reason": r"\bUserDefaults\b|\.creationDate\b|\.modificationDate\b|\bsystemUptime\b|mach_absolute_time|volumeAvailableCapacity|systemFreeSize|activeInputModes",
    "adid": r"ASIdentifierManager|advertisingIdentifier",
    "att": r"ATTrackingManager|requestTrackingAuthorization",
    "unsub": r"(?i)unsubscribe|opt[- ]?out|수신\s?거부|수신\s?동의\s?철회|abmelden|désinscri|email[-_ ]?preferences",
    "birth": r"(?i)(?:name|id)\s*=\s*[\"'](?:birth\w*|dob|date_?of_?birth|age)[\"']|<label>[^<]{0,20}(?:생년월일|Geburtsdatum|date of birth|birthday)"
             r"|(?:TextField|Text|label\s*=\s*\{\s*Text)\s*\(\s*[\"'](?:생년월일|Geburtsdatum|date of birth|birthday|birth date)",
    "age_gate": r"(?i)\bage\s*[<>]=?\s*(?:13|14|16)\b|\b(?:13|14|16)\s*[<>]=?\s*age\b|under\s?(?:13|14|16)\b|만\s?14\s?세|14세\s?미만|법정\s?대리인"
                r"|parental\s+consent|guardian|is_?minor|isMinor|\bCOPPA\b",
    "transfer_text": r"(?i)국외\s?이전|국외\s?(?:보관|처리\s?위탁)|overseas transfer|cross-border transfer",
    "foreign_proc": r"(?i)firebase|firestore|supabase\.co|amazonaws\.com|\bstripe\b|segment\.(?:io|com)|sentry\.io|mixpanel|amplitude|google-analytics|googletagmanager"
                    r"|\bus-(?:east|west)-[12]\b|\beu-(?:west|central)-\d\b|\bus-central1\b",
}.items()}
PURPOSE_KEYS = [
    (re.compile(r"CLLocationManager|requestWhenInUseAuthorization|requestAlwaysAuthorization"), "NSLocationWhenInUseUsageDescription"),
    (re.compile(r"AVCaptureDevice|AVCaptureSession"), "NSCameraUsageDescription"),
    (re.compile(r"PHPhotoLibrary\.requestAuthorization|PHAsset\.fetchAssets"), "NSPhotoLibraryUsageDescription"),
    (re.compile(r"CNContactStore"), "NSContactsUsageDescription"),
    (re.compile(r"HKHealthStore"), "NSHealthShareUsageDescription"),
    (re.compile(r"ATTrackingManager"), "NSUserTrackingUsageDescription"),
    (re.compile(r"AVAudioRecorder|requestRecordPermission"), "NSMicrophoneUsageDescription"),
]
MARKETING_MAIL = re.compile(r"(?i)(newsletter|marketing|promo|campaign|digest)")


def first(facts, key, rel, i, line):
    if key not in facts:
        facts[key] = (rel, i, line)


def legal_facts(rel, base, e, text, facts):
    """Collect, per file, the presence facts the project-level legal checks need."""
    if base.lower().endswith((".md", ".txt", ".rst")) or is_test(rel):
        return
    ui = e in TPL or e in JS or e in (".swift", ".kt", ".dart") or (e == ".xml" and "/res/layout" in "/" + rel)
    code = e in CODE or e in TPL
    lines = text.splitlines()
    if base == "Info.plist":
        facts.setdefault("plist_keys", set()).update(re.findall(r"<key>(NS\w+UsageDescription)</key>", text))
        facts["ios_plist"] = rel
    if base == "PrivacyInfo.xcprivacy":
        facts["privacy_manifest"] = rel
    if ui and LG["signup_action"].search(text) and LG["password"].search(text):
        n = next((i for i, l in enumerate(lines, 1) if LG["password"].search(l)), 1)
        facts.setdefault("signup_ui", []).append((rel, n, lines[n - 1] if lines else ""))
        if LG["consent_ui"].search(text):
            facts.setdefault("signup_ui_with_consent", set()).add(rel)
        b = next(((i, l) for i, l in enumerate(lines, 1) if LG["birth"].search(l)), None)
        if b:
            first(facts, "birth_ui", rel, b[0], b[1])
    if MARKETING_MAIL.search(base) and (e in TPL or e in (".txt", ".mjml")) and re.search(r"(?i)(^|/)(e?mails?|mailers?|newsletters?|templates?)/", rel):
        if not LG["unsub"].search(text):
            facts.setdefault("mail_no_unsub", []).append((rel, 1, base))
    if not (code or base == "Info.plist" or e in (".strings", ".xml", ".json")):
        return
    for i, line in enumerate(lines[:20000], 1):
        if len(line) > 2000 or line.lstrip().startswith(COMMENT_PREFIXES):
            continue
        for key in ("acct_create", "acct_delete", "privacy_link", "commerce", "bizinfo", "age_gate", "transfer_text", "foreign_proc"):
            if LG[key].search(line):
                first(facts, key, rel, i, line)
        if e in (".swift", ".m", ".mm"):
            for key in ("req_reason", "adid", "att"):
                if LG[key].search(line):
                    first(facts, key, rel, i, line)
            for rx, k in PURPOSE_KEYS:
                if rx.search(line):
                    first(facts, "purpose:" + k, rel, i, line)


def check_legal(facts, juris, out):
    """Absence checks over the whole project (only meaningful on full scans)."""
    applied = set(juris["applied"]) | set(juris["platforms"])
    signup = facts.get("signup_ui") or []
    for rel, i, line in signup:
        if rel not in facts.get("signup_ui_with_consent", set()):
            out.append(cand(mk("legal-signup-no-consent", "Sign-up form with no terms/privacy notice or consent", "medium", "medium", "", "LEGAL",
                               "legal", "Notice at collection: KR PIPA 15(2)/22(1), GDPR 13(1), CCPA 1798.100(a). Check other screens before reporting.",
                               ["KR", "EU", "UK", "US-CA"]), rel, i, line))
    creates = facts.get("acct_create") or (signup[0] if signup else None)
    if creates and "acct_delete" not in facts:
        rel, i, line = creates
        out.append(cand(mk("legal-no-account-deletion", "Accounts can be created but no account deletion path found", "medium", "medium", "", "LEGAL",
                           "legal", "Apple 5.1.1(v), Google Play account deletion, GDPR 17, CCPA 1798.105, KR PIPA 36-37.",
                           ["APPLE", "GOOGLE-PLAY", "EU", "UK", "US-CA", "KR"]), rel, i, line))
    if (creates or "commerce" in facts) and "privacy_link" not in facts:
        rel, i, line = creates or facts["commerce"]
        out.append(cand(mk("legal-no-privacy-policy", "Personal data collected but no privacy policy link anywhere", "medium", "medium", "", "LEGAL",
                           "legal", "KR PIPA 30, GDPR 13, CalOPPA B&P 22575, Apple 5.1.1(i), Play User Data policy.",
                           ["KR", "EU", "UK", "US-CA", "APPLE", "GOOGLE-PLAY"]), rel, i, line))
    if "KR" in applied and "commerce" in facts and "bizinfo" not in facts:
        rel, i, line = facts["commerce"]
        out.append(cand(mk("legal-kr-ecommerce-identity", "Online store shows no operator identity (상호·대표자·사업자등록번호·통신판매업 신고번호)",
                           "medium", "medium", "", "LEGAL", "legal", "전자상거래법 10(1), 13(1).", ["KR"]), rel, i, line))
    if "req_reason" in facts and "privacy_manifest" not in facts:
        rel, i, line = facts["req_reason"]
        out.append(cand(mk("legal-ios-privacy-manifest", "Required-reason API used but the app has no PrivacyInfo.xcprivacy", "medium", "high", "",
                           "APPLE", "legal", "App Store Connect rejects uploads without declared reasons (since 2024-05-01).", ["APPLE"]), rel, i, line))
    if "ios_plist" in facts:
        for key in sorted(k for k in facts if k.startswith("purpose:")):
            need = key.split(":", 1)[1]
            if need not in facts.get("plist_keys", set()):
                rel, i, line = facts[key]
                out.append(cand(mk("legal-ios-purpose-string", "Protected resource used without its Info.plist purpose string (%s)" % need,
                                   "medium", "high", "", "APPLE", "legal", "Guideline 5.1.1(ii): purpose strings must describe the use.",
                                   ["APPLE"]), rel, i, line))
    if "adid" in facts and "att" not in facts:
        rel, i, line = facts["adid"]
        out.append(cand(mk("legal-ios-att-missing", "Advertising identifier read without App Tracking Transparency", "medium", "high", "", "APPLE",
                           "legal", "Guideline 5.1.2(i): explicit ATT permission before tracking.", ["APPLE", "EU", "UK"]), rel, i, line))
    for rel, i, line in facts.get("mail_no_unsub") or []:
        out.append(cand(mk("legal-marketing-email-no-unsubscribe", "Marketing email template without an unsubscribe/opt-out", "medium", "medium", "",
                           "LEGAL", "legal", "KR 정보통신망법 50(4); US CAN-SPAM 15 USC 7704(a)(3), (a)(5)(A).", ["KR", "US", "EU", "UK"]), rel, i, line))
    if "birth_ui" in facts and "age_gate" not in facts:
        rel, i, line = facts["birth_ui"]
        out.append(cand(mk("legal-no-age-gate", "Sign-up asks for age/birth date but no minimum-age or guardian-consent handling found", "low", "low", "",
                           "LEGAL", "legal", "KR PIPA 22-2 (under 14), GDPR 8 (13-16), COPPA 16 CFR 312.5 (under 13).", ["KR", "EU", "UK", "US"]),
                        rel, i, line))
    if "KR" in applied and "foreign_proc" in facts and "transfer_text" not in facts:
        rel, i, line = facts["foreign_proc"]
        out.append(cand(mk("legal-kr-overseas-transfer", "Personal data likely stored/processed abroad with no 국외 이전 disclosure found", "low", "low", "",
                           "LEGAL", "legal", "PIPA 28-8(1)3: disclose transfer items in the privacy policy or notify; else separate consent.",
                           ["KR"]), rel, i, line))


def changed_files(root, ref):
    out = set()
    for args in (["diff", "--name-only", ref + "...HEAD"], ["diff", "--name-only"], ["diff", "--name-only", "--cached"],
                 ["ls-files", "--others", "--exclude-standard"]):
        out.update((git(root, *args) or "").splitlines())
    return sorted(f for f in out if f)


def scan(root, only=None, excludes=(), max_per_rule=40, market=None):
    root = os.path.abspath(root)
    out, sql_files, facts, passed = [], [], {}, []
    supabase = os.path.isdir(os.path.join(root, "supabase"))
    nfiles = 0
    for full in walk(root, excludes, only):
        rel = os.path.relpath(full, root).replace(os.sep, "/")
        base = os.path.basename(full)
        e = ext_of(full)
        if base.endswith(".plist") or base == "Info.plist":
            check_plist(rel, full, out)
        text = read_text(full)
        if text is None:
            continue
        nfiles += 1
        if base.endswith((".min.js", ".map", ".lock")) or base in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
            continue
        scan_secrets(rel, text, out)
        if e in CODE or e in (".env", ".yml", ".yaml", ".json", ".xml", ".properties", ".toml", ".ini", ".cfg", ".conf", ".gradle", ".kts", ".tf"):
            scan_generic_secrets(rel, text, out)
        scan_rules(rel, base, e, text, CODE_RULES + CONFIG_RULES + LEGAL_RULES, out)
        legal_facts(rel, base, e, text, facts)
        if not is_test(rel):
            structured.check_config(rel, e, text, out, passed, cand, mk)
            structured.check_licenses(rel, base, e, text, out, passed, cand)
        structured.notice_facts(rel, base, e, text, facts)
        if base == "AndroidManifest.xml":
            check_manifest(rel, full, root, out)
        elif base.endswith(".xml") and "network_security_config" in base:
            pass  # reached via the manifest; standalone check below if no manifest references it
        if base in ("firestore.rules", "storage.rules", "database.rules.json") or e == ".rules":
            check_firebase_rules(rel, text, out)
        if e == ".sql":
            sql_files.append((rel, text))
            if "supabase" in text.lower() or "auth.uid()" in text:
                supabase = True
        if base.startswith("Dockerfile") or base.endswith(".dockerfile") or base == "Containerfile":
            check_dockerfile(rel, text, out)
        if re.match(r"\.github/workflows/.+\.ya?ml$", rel):
            check_workflow(rel, text, out)
        if base.startswith(".env") and not re.search(r"\.(example|sample|template|dist)$", base):
            out.append(cand(mk("env-file-present", ".env file in the project tree", "medium", "high", "CWE-538", "A02:2025", "review",
                               "Must be gitignored. If tracked in git, every secret in it is leaked: rotate and purge history."),
                            rel, 1, base))
    # network_security_config files not referenced from a manifest we parsed
    seen = {c["file"] for c in out if c["rule"].startswith("android-nsc")}
    for full in walk(root, excludes, only):
        if "network_security_config" in os.path.basename(full) and full.endswith(".xml"):
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if rel not in seen:
                check_nsc(rel, full, out)
    if only is not None:
        # RLS may be enabled in a migration outside the changed set: read all SQL, report only scoped files
        scoped = {r for r, _ in sql_files}
        sql_files = []
        for full in walk(root, excludes):
            if full.endswith(".sql"):
                text = read_text(full)
                if text is not None:
                    sql_files.append((os.path.relpath(full, root).replace(os.sep, "/"), text))
                    if "supabase" in text.lower() or "auth.uid()" in text:
                        supabase = True
    else:
        scoped = None
    if supabase or any("supabase" in r for r, _ in sql_files):
        rls = []
        check_sql_rls(sql_files, rls, True)
        out.extend(c for c in rls if scoped is None or c["file"] in scoped)
    juris = jurisdiction(root, excludes, market)
    if only is None:  # absence checks need the whole project
        check_legal(facts, juris, out)
        structured.check_notice_gap(facts, out, passed, cand)
    # Only the law of the published markets (and the stores the app ships to) is in scope: other leads are withheld
    in_scope = set(juris["applied"]) | set(juris["platforms"]) | {"LICENSE"}  # licenses are contracts, not national law
    withheld, kept = {}, []
    for c in out:
        if c["kind"] == "legal":
            js = in_scope & set(c.get("jurisdictions") or [])
            if not js:
                withheld[c["rule"]] = withheld.get(c["rule"], 0) + 1
                continue
            c["jurisdictions"] = sorted(js)
        kept.append(c)
    out = kept
    # tracked .env
    tracked = [f for f in (git(root, "ls-files") or "").splitlines() if re.search(r"(^|/)\.env(\.[\w-]+)?$", f)
               and not re.search(r"\.(example|sample|template|dist)$", f)]
    for f in tracked:
        out.append(cand(mk("env-file-tracked", ".env file committed to git", "high", "high", "CWE-538", "A04:2025",
                           hint="Rotate every secret it contains; git rm --cached; purge history (git filter-repo)."), f, 1, f))
    # de-duplicate identical rule/file/line and cap per rule
    uniq, seenk, counts, truncated = [], set(), {}, {}
    for c in out:
        k = (c["rule"], c["file"], c["line"], c.get("secret_fingerprint"))  # two keys on one line are two leaks
        if k in seenk:
            continue
        seenk.add(k)
        counts[c["rule"]] = counts.get(c["rule"], 0) + 1
        if counts[c["rule"]] > max_per_rule:
            truncated[c["rule"]] = counts[c["rule"]]
            continue
        uniq.append(c)
    uniq.sort(key=lambda c: (SEV_ORDER.index(c["severity"]), c["in_test"], c["file"], c["line"]))
    by_sev = {}
    for c in uniq:
        by_sev[c["severity"]] = by_sev.get(c["severity"], 0) + 1
    return {"root": root, "files_scanned": nfiles, "candidates_total": len(uniq), "by_severity": by_sev,
            "truncated_rules": truncated,
            "jurisdiction": dict({k: juris[k] for k in ("decision", "markets", "applied", "not_covered", "platforms", "platform_evidence",
                                                        "scores", "note")},
                                 legal_leads_out_of_scope=withheld),
            "legal_project_checks": "ran" if only is None else "skipped (scoped scan: absence checks need the whole project)",
            "passed_checks": passed[:200],
            "note": "Candidates are unverified leads. Trace source->sink and check guards before reporting.",
            "candidates": uniq}


# ----------------------------------------------------------------- render
def validate(doc):
    errs = []
    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        return ["top level must be an object with a 'findings' array"]
    ids = set()
    if not isinstance(doc.get("meta", {}), dict):
        errs.append("meta must be an object")
    for n, f in enumerate(doc["findings"]):
        where = "findings[%d]" % n
        if not isinstance(f, dict):
            errs.append("%s: must be an object" % where)
            continue
        for k in ("id", "title", "fix", "scenario", "impact", "verification", "kind", "severity", "confidence", "status"):
            if k in f and not isinstance(f[k], str):
                errs.append("%s: '%s' must be a string" % (where, k))
        if "evidence" in f and not isinstance(f["evidence"], dict):
            errs.append("%s: evidence must be an object {source, path, sink, guards}" % where)
        for k in ("id", "kind", "title", "severity", "confidence", "location", "fix"):
            if not f.get(k):
                errs.append("%s: missing '%s'" % (where, k))
        if f.get("id") in ids:
            errs.append("%s: duplicate id %s" % (where, f.get("id")))
        ids.add(f.get("id"))
        if f.get("kind") and f["kind"] not in KINDS:
            errs.append("%s: kind must be one of %s" % (where, sorted(KINDS)))
        if f.get("severity") and f["severity"] not in SEV_ORDER:
            errs.append("%s: severity must be one of %s" % (where, SEV_ORDER))
        if f.get("confidence") and f["confidence"] not in CONFS:
            errs.append("%s: confidence must be one of %s" % (where, sorted(CONFS)))
        if f.get("status", "open") not in STATUSES:
            errs.append("%s: status must be one of %s" % (where, sorted(STATUSES)))
        loc = f.get("location") or {}
        if not isinstance(loc, dict) or not loc.get("file"):
            errs.append("%s: location.file required" % where)
        if f.get("kind") == "legal":
            errs += validate_legal(f, where)
        errs += validate_evidence_model(f, where)
        if f.get("kind") == "vulnerability":
            ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
            if f.get("evidence_type", "source_trace") == "source_trace":
                for k in ("source", "sink"):
                    if not ev.get(k):
                        errs.append("%s: vulnerability needs evidence.%s (file:line)" % (where, k))
            elif not ev.get("observed"):
                errs.append("%s: %s evidence needs evidence.observed (file:line of the setting/record)" % (where, f["evidence_type"]))
            if not f.get("scenario"):
                errs.append("%s: vulnerability needs an attack 'scenario'" % where)
            if f.get("severity") == "info":
                errs.append("%s: a vulnerability cannot be 'info' (use kind=hardening)" % where)
            if f.get("severity") in ("critical", "high") and not f.get("verification") and f.get("evidence_status") != "needs_runtime":
                errs.append("%s: critical/high vulnerability needs 'verification' (independent verifier verdict + reasoning)" % where)
    meta = doc.get("meta") if isinstance(doc.get("meta"), dict) else {}
    errs += validate_meta(meta)
    audit_date = meta.get("audit_date") or (meta.get("date") if DATE.match(str(meta.get("date") or "")) else None)
    for n, f in enumerate(doc["findings"]):
        if isinstance(f, dict) and f.get("kind") == "legal":
            errs += validate_effective(f, "findings[%d]" % n, audit_date)
    if any(isinstance(f, dict) and f.get("kind") == "legal" for f in doc["findings"]):
        jd = meta.get("jurisdiction")
        lists_ok = isinstance(jd, dict) and all(isinstance(jd.get(k, []), list) for k in ("markets", "applied", "not_covered", "platforms"))
        if not lists_ok:
            errs.append("meta.jurisdiction {decision, markets, applied, not_covered, platforms} is required when legal findings exist")
        elif jd.get("decision") not in ("determined", "specified", "undetermined"):
            errs.append("meta.jurisdiction.decision must be 'determined', 'specified' or 'undetermined'")
        elif jd["decision"] != "undetermined" and not jd.get("markets"):
            errs.append("meta.jurisdiction.markets must list the published markets (else decision 'undetermined')")
        else:
            scope = set(jd.get("platforms") or []) | {"LICENSE"} | (set() if jd["decision"] == "undetermined" else
                                                                     set(jd.get("markets") or []) | set(jd.get("applied") or []))
            for n, f in enumerate(doc["findings"]):
                if not (isinstance(f, dict) and f.get("kind") == "legal"):
                    continue
                out_js = [j for j in f.get("jurisdictions") or [] if j not in scope]
                if out_js:
                    errs.append("findings[%d]: jurisdictions %s are outside the published markets/stores %s: drop them"
                                % (n, out_js, sorted(scope)))
                for k, b in enumerate(f.get("legal_basis") or []):
                    if isinstance(b, dict) and b.get("jurisdiction") not in scope:
                        errs.append("findings[%d].legal_basis[%d]: 'jurisdiction' %r is not a published market/store %s"
                                    % (n, k, b.get("jurisdiction"), sorted(scope)))
    return errs


def validate_evidence_model(f, where):
    errs = []
    et, es, vm = f.get("evidence_type"), f.get("evidence_status"), f.get("verification_mode")
    if et is not None and et not in EVIDENCE_TYPES:
        errs.append("%s: evidence_type must be one of %s" % (where, sorted(EVIDENCE_TYPES)))
    if es is not None and es not in EVIDENCE_STATUSES:
        errs.append("%s: evidence_status must be one of %s (rejected leads belong in coverage.control_reviews)" % (where, sorted(EVIDENCE_STATUSES)))
    if et == "contract" and es != "needs_runtime" and f.get("kind") != "legal":
        errs.append("%s: a contract/spec shows what should happen, not what the code does: set evidence_status needs_runtime, "
                    "or trace the code (source_trace)" % where)
    if vm is not None and vm not in VERIFICATION_MODES:
        errs.append("%s: verification_mode must be one of %s" % (where, sorted(VERIFICATION_MODES)))
    checks = f.get("checks")
    if checks is not None:
        if not isinstance(checks, list):
            errs.append("%s: checks must be a list of {control, verdict, evidence}" % where)
        else:
            for k, c in enumerate(checks):
                if not isinstance(c, dict) or not isinstance(c.get("control"), str) or c.get("verdict") not in CHECK_VERDICTS:
                    errs.append("%s.checks[%d]: needs control (string) and verdict %s" % (where, k, sorted(CHECK_VERDICTS)))
                elif c.get("severity") is not None and c["severity"] not in SEV_ORDER:
                    errs.append("%s.checks[%d]: severity must be one of %s" % (where, k, SEV_ORDER))
    return errs


def validate_meta(meta):
    errs = []
    if meta.get("audit_date") is not None and not DATE.match(str(meta["audit_date"])):
        errs.append("meta.audit_date must be YYYY-MM-DD")
    cov = meta.get("coverage") if isinstance(meta.get("coverage"), dict) else {}
    sc = cov.get("scanner")
    if sc is not None and (not isinstance(sc, dict) or sc.get("status") not in SCANNER_STATUSES):
        errs.append("meta.coverage.scanner must be {status: %s, reason}" % "|".join(sorted(SCANNER_STATUSES)))
    elif isinstance(sc, dict) and sc["status"] != "ran" and not sc.get("reason"):
        errs.append("meta.coverage.scanner.reason is required when the scanner did not run")
    rv = cov.get("control_reviews")
    if rv is not None:
        if not isinstance(rv, list):
            errs.append("meta.coverage.control_reviews must be a list")
        else:
            for k, r in enumerate(rv):
                if not isinstance(r, dict) or not isinstance(r.get("control"), str) or r.get("verdict") not in REVIEW_VERDICTS:
                    errs.append("meta.coverage.control_reviews[%d]: needs control and verdict %s" % (k, sorted(REVIEW_VERDICTS)))
    jd = meta.get("jurisdiction") if isinstance(meta.get("jurisdiction"), dict) else {}
    pe = jd.get("platform_evidence")
    if pe is not None and (not isinstance(pe, dict) or any(v not in ("code", "store-listing") for v in pe.values())):
        errs.append("meta.jurisdiction.platform_evidence values must be 'code' or 'store-listing'")
    return errs


def validate_effective(f, where, audit_date):
    """A provision verified for this report must be the version in force on the audit date."""
    errs = []
    for n, b in enumerate(f.get("legal_basis") or []):
        if not isinstance(b, dict):
            continue
        w = "%s.legal_basis[%d]" % (where, n)
        for k in ("effective_from", "effective_to", "retrieved_at"):
            if b.get(k) is not None and not DATE.match(str(b[k])):
                errs.append("%s: %s must be YYYY-MM-DD" % (w, k))
        if b.get("source_type") is not None and b["source_type"] not in SOURCE_TYPES:
            errs.append("%s: source_type must be one of %s" % (w, sorted(SOURCE_TYPES)))
        if b.get("verified") and audit_date:
            ef, et = str(b.get("effective_from") or ""), str(b.get("effective_to") or "")
            if DATE.match(ef) and ef > audit_date:
                errs.append("%s: version effective %s is not yet in force on the audit date %s: cite the version in force, or "
                            "set verified=false" % (w, ef, audit_date))
            if DATE.match(et) and et < audit_date:
                errs.append("%s: version ended %s, before the audit date %s: cite the version in force" % (w, et, audit_date))
    return errs


def is_draft_finding(f):
    """Critical/high findings whose refutation was not done by an independent agent keep the report a draft."""
    return (f.get("severity") in ("critical", "high") and f.get("status", "open") in ("open", "needs-manual")
            and f.get("evidence_status") != "needs_runtime" and f.get("verification_mode") in ("same_model_refutation", "unavailable"))


def validate_legal(f, where):
    errs = []
    js = f.get("jurisdictions")
    if not isinstance(js, list) or not js or not all(isinstance(x, str) for x in js):
        errs.append("%s: legal finding needs 'jurisdictions' (list of codes, e.g. [\"KR\"])" % where)
    basis = f.get("legal_basis")
    if not isinstance(basis, list) or not basis:
        errs.append("%s: legal finding needs 'legal_basis' (law, provision, verified, source)" % where)
        basis = []
    for n, b in enumerate(basis):
        w = "%s.legal_basis[%d]" % (where, n)
        if not isinstance(b, dict):
            errs.append("%s: must be an object" % w)
            continue
        for k in ("law", "provision"):
            if not isinstance(b.get(k), str) or not b.get(k):
                errs.append("%s: '%s' required" % (w, k))
        if not isinstance(b.get("verified"), bool):
            errs.append("%s: 'verified' must be true or false" % w)
        elif b["verified"] and not re.match(r"https?://", str(b.get("source") or "")):
            errs.append("%s: verified basis needs a 'source' URL (else set verified=false)" % w)
        if b.get("checked_via", "reference") not in ("reference", "web"):
            errs.append("%s: 'checked_via' must be 'reference' (legal.md) or 'web'" % w)
        elif b.get("checked_via") == "web" and b.get("verified") and not re.match(r"\d{4}-\d{2}-\d{2}$", str(b.get("checked") or "")):
            errs.append("%s: a basis verified on the web needs 'checked' (YYYY-MM-DD)" % w)
    ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
    if not ev.get("observed"):
        errs.append("%s: legal finding needs evidence.observed (file:line of what the product does)" % where)
    if f.get("severity") in ("critical", "high") and not f.get("verification"):
        errs.append("%s: critical/high legal finding needs 'verification' (independent verifier verdict)" % where)
    return errs


def loc_str(loc):
    """Markdown location: `file:line` (`symbol`)."""
    s = "`%s%s`" % (loc.get("file", "?"), ":%s" % loc["line"] if loc.get("line") else "")
    if loc.get("symbol"):
        s += " (`%s`)" % str(loc["symbol"]).replace("`", "")
    return s


def md_finding(f):
    o = ["### %s · %s · %s" % (f["id"], f["severity"].upper(), f["title"]), ""]
    meta = ["**Location:** %s" % loc_str(f["location"])]
    if f.get("cwe"):
        meta.append("**CWE:** %s" % f["cwe"])
    if f.get("standards"):
        meta.append("**Standards:** %s" % ", ".join(f["standards"]))
    meta.append("**Confidence:** %s" % f["confidence"])
    meta.append("**Status:** %s" % f.get("status", "open"))
    if f.get("evidence_type") or f.get("evidence_status"):
        meta.append("**Evidence basis:** %s" % " / ".join(x for x in (f.get("evidence_type"), f.get("evidence_status")) if x))
    if f.get("verification_mode"):
        meta.append("**Verified by:** %s" % {"independent_agent": "independent agent", "same_model_refutation":
                                             "same model only (not independent)", "unavailable": "not verified"}[f["verification_mode"]])
    o.append(" · ".join(meta))
    o.append("")
    if f.get("jurisdictions"):
        o += ["**Jurisdictions:** %s" % ", ".join(f["jurisdictions"]), ""]
    if f.get("legal_basis"):
        o.append("**Legal basis**")
        for b in f["legal_basis"]:
            o.append("- %s %s%s%s%s" % (b.get("law", ""), b.get("provision", ""),
                                      " — " + b["note"] if b.get("note") else "",
                                      " · in force %s–%s" % (b.get("effective_from", "?"), b.get("effective_to") or "")
                                      if b.get("effective_from") else "",
                                      (" ([source](%s)%s)" % (b["source"], ", checked on the web %s" % b.get("checked", "")
                                                               if b.get("checked_via") == "web" else ""))
                                      if b.get("verified") and b.get("source")
                                      else " (**not verified** against the primary source)"))
        o.append("")
    ev = f.get("evidence") or {}
    if ev:
        o.append("**Evidence**")
        for k in ("source", "path", "sink", "guards", "observed", "requirement"):
            if ev.get(k):
                o.append("- %s: %s" % (k.capitalize(), ev[k]))
        o.append("")
    if f.get("checks"):
        o += ["**Controls**", "", "| Control | Verdict | Severity | Evidence |", "|---|---|---|---|"]
        for c in f["checks"]:
            o.append("| %s | %s | %s | %s |" % (c.get("control", ""), c.get("verdict", ""), c.get("severity", "—"),
                                                str(c.get("evidence", "")).replace("|", "\\|")))
        o.append("")
    for key, label in (("scenario", "Attack scenario"), ("impact", "Impact"), ("exposure", "Legal exposure"),
                       ("verification", "Independent verification"),
                       ("fix", "Fix"), ("verify", "Verify the fix"),
                       ("fix_note", "Fix applied")):
        if f.get(key):
            o += ["**%s**" % label, "", str(f[key]).strip(), ""]
    return "\n".join(o)


def render(doc, out_dir, invalid=None):
    """Write REPORT.md + report.sarif. `invalid` (validation errors) writes REPORT.draft.md only, so the work is kept."""
    meta = doc.get("meta", {}) if isinstance(doc.get("meta"), dict) else {}
    usable = [f for f in doc["findings"] if isinstance(f, dict) and f.get("kind") in KINDS and f.get("severity") in SEV_ORDER
              and isinstance(f.get("location"), dict) and f.get("id") and f.get("title")] if invalid else doc["findings"]
    for f in usable:
        f.setdefault("confidence", "low")
    fs = sorted(usable, key=lambda f: (KIND_ORDER[f["kind"]], SEV_ORDER.index(f["severity"]), str(f["id"])))
    pending = [f for f in fs if f.get("evidence_status") == "needs_runtime" and f["kind"] != "legal"]
    vulns = [f for f in fs if f["kind"] == "vulnerability" and f not in pending]
    hard = [f for f in fs if f["kind"] == "hardening" and f not in pending]
    legal = [f for f in fs if f["kind"] == "legal"]
    open_ = lambda f: f.get("status", "open") in ("open", "needs-manual")  # noqa: E731
    drafts = [f for f in fs if is_draft_finding(f)]
    title = "# Security Audit Report: %s" % meta.get("target", os.path.basename(os.getcwd()))
    if invalid:
        title += " (DRAFT — findings.json did not validate)"
    elif drafts:
        title += " (DRAFT — independent verification pending)"
    o = [title, ""]
    if invalid:
        o += ["> **Draft.** `render` refused the final report; the findings below are unvalidated. Fix findings.json and re-run "
              "`bulwark.py render`.", ">"] + ["> - %s" % e for e in invalid] + [""]
    hdr = []
    for k, label in (("date", "Date"), ("mode", "Mode"), ("commit", "Commit"), ("auditor", "Auditor")):
        if meta.get(k):
            hdr.append("**%s:** %s" % (label, meta[k]))
    if meta.get("stack"):
        hdr.append("**Stack:** %s" % ", ".join(meta["stack"]))
    o += [" · ".join(hdr), ""]
    blockers = [f for f in vulns if f["severity"] in ("critical", "high") and open_(f)]
    o += ["## Verdict", ""]
    if drafts:
        o += ["**Draft:** %d open critical/high finding%s %s refuted by the same model only or not at all (verification_mode); "
              "this is not a verified final report. Re-run the verification with an independent agent." % (
                  len(drafts), "" if len(drafts) == 1 else "s", "was" if len(drafts) == 1 else "were"), ""]
    if blockers:
        o.append("**Not release-ready:** %d open critical/high vulnerabilit%s." % (len(blockers), "y" if len(blockers) == 1 else "ies"))
    elif any(open_(f) for f in vulns):
        o.append("**No open critical/high vulnerabilities.** Medium/low issues remain; schedule them.")
    else:
        o.append("**No open verified vulnerabilities** in the audited scope. See coverage for what was examined.")
    if legal:
        lb = [f for f in legal if f["severity"] in ("critical", "high") and open_(f)]
        o += ["", "**Legal:** %s" % ("%d open critical/high legal risk%s (separate from security; see Legal & compliance)."
                                     % (len(lb), "" if len(lb) == 1 else "s") if lb else
                                     "no open critical/high legal risks; %d open lower-rated item%s." % (
                                         len([f for f in legal if open_(f)]), "" if len([f for f in legal if open_(f)]) == 1 else "s"))]
    if meta.get("summary"):
        o += ["", meta["summary"]]
    cols = [("Vulnerabilities", vulns), ("Hardening gaps", hard)] + ([("Legal risks", legal)] if legal else [])
    o += ["", "| Severity | " + " | ".join("%s (open / total)" % c for c, _ in cols) + " |", "|---" * (len(cols) + 1) + "|"]
    for s in SEV_ORDER:
        rows = [[f for f in group if f["severity"] == s] for _, group in cols]
        if any(rows):
            o.append("| %s | %s |" % (s.capitalize(), " | ".join("%d / %d" % (sum(map(open_, r)), len(r)) for r in rows)))
    o.append("")
    top = [f for f in vulns + hard if open_(f)][:7]
    if top:
        o += ["## Fix first", ""]
        for n, f in enumerate(top, 1):
            o.append("%d. **%s** [%s] %s · %s" % (n, f["id"], f["severity"].upper(), f["title"], loc_str(f["location"])))
        o.append("")
    tm = meta.get("threat_model")
    if tm:
        o += ["## Threat model", "", tm if isinstance(tm, str) else json.dumps(tm, indent=2, ensure_ascii=False), ""]
    if vulns:
        o += ["## Vulnerabilities", ""] + [md_finding(f) for f in vulns]
    if pending:
        o += ["## Needs runtime confirmation", "",
              "_Configuration or contract evidence shows the weakness may exist, but exploitation depends on code or runtime "
              "behaviour not present in the snapshot. Not counted in the verdict._", "",
              "| ID | Potential severity | Finding | Evidence | Location |", "|---|---|---|---|---|"]
        for f in pending:
            o.append("| %s | %s | %s | %s | %s |" % (f["id"], f["severity"], f["title"].replace("|", "\\|"), f.get("evidence_type", "—"),
                                                    loc_str(f["location"])))
        o += [""] + [md_finding(f) for f in pending]
    if hard:
        o += ["## Hardening gaps", "", "| ID | Severity | Gap | Location | Status |", "|---|---|---|---|---|"]
        for f in hard:
            o.append("| %s | %s | %s | %s | %s |" % (f["id"], f["severity"], f["title"].replace("|", "\\|"), loc_str(f["location"]), f.get("status", "open")))
        o += [""] + [md_finding(f) for f in hard]
    jd = meta.get("jurisdiction")
    if legal or jd:
        o += ["## Legal & compliance", "",
              "_A code-level review of legal requirements, not legal advice. Each basis is marked verified (checked against the cited "
              "primary source) or not verified; have counsel confirm before acting on high-impact items._", ""]
        if isinstance(jd, dict):
            o.append("**Published markets:** %s (%s)" % (", ".join(jd.get("markets") or []) or "undetermined", jd.get("decision", "?")))
            if jd.get("platforms"):
                pe = jd.get("platform_evidence") or {}
                o.append("**Store policies applied:** %s" % ", ".join(
                    p + (" (app code present; store distribution not confirmed — applies if distributed)" if pe.get(p) == "code" else "")
                    for p in jd["platforms"]))
            o.append("Only the law of these markets and stores is applied; other countries' laws are not checked or reported."
                     if jd.get("decision") != "undetermined" else
                     "The published market could not be determined: no country's law was applied, only store policies. "
                     "Rerun with the markets (`/bulwark:audit legal market=KR`) to check national law.")
            for sg in jd.get("signals") or []:
                o.append("- " + (sg if isinstance(sg, str) else "%s · %s · %s" % (sg.get("jurisdiction", ""), sg.get("kind", ""), sg.get("evidence", ""))))
            if jd.get("not_covered"):
                o.append("**Not covered:** %s" % ", ".join(jd["not_covered"]))
            o.append("")
        if legal:
            o += ["| ID | Severity | Legal risk | Jurisdictions | Location | Status |", "|---|---|---|---|---|---|"]
            for f in legal:
                o.append("| %s | %s | %s | %s | %s | %s |" % (f["id"], f["severity"], f["title"].replace("|", "\\|"),
                                                           ", ".join(f.get("jurisdictions") or []), loc_str(f["location"]), f.get("status", "open")))
            o += [""] + [md_finding(f) for f in legal]
    mx = meta.get("authz_matrix")
    if mx:
        o += ["## Authorization matrix", "", "| Method | Endpoint / action | AuthN | AuthZ (owner/role) | Notes |", "|---|---|---|---|---|"]
        for r in mx:
            o.append("| %s | `%s` | %s | %s | %s |" % (r.get("method", ""), r.get("endpoint", ""), r.get("authn", ""), r.get("authz", ""), r.get("notes", "")))
        o.append("")
    cov = meta.get("coverage") or {}
    if cov:
        o += ["## Coverage", ""]
        for k, label in (("scanned", "Examined"), ("excluded", "Excluded"), ("tools", "Tools"), ("not_covered", "Not covered / needs dynamic testing")):
            v = cov.get(k)
            if not v:
                continue
            o.append("**%s:**" % label)
            for item in v if isinstance(v, list) else [v]:
                o.append("- " + (item if isinstance(item, str) else ", ".join("%s: %s" % kv for kv in item.items())))
            o.append("")
        sc = cov.get("scanner")
        if isinstance(sc, dict):
            o += ["**Scanner:** %s%s" % (sc.get("status"), " — " + sc["reason"] if sc.get("reason") else ""), ""]
        rv = cov.get("control_reviews")
        if rv:
            o += ["**Controls reviewed (passed, rejected or conditional):**", "", "| Control | Verdict | Evidence |", "|---|---|---|"]
            for r in rv:
                o.append("| %s | %s | %s |" % (r.get("control", ""), r.get("verdict", ""), str(r.get("evidence", "")).replace("|", "\\|")))
            o.append("")
        if "candidates_total" in cov:
            o.append("Scanner candidates: %s total, %s confirmed, %s rejected as false positives after tracing." % (
                cov.get("candidates_total"), cov.get("candidates_confirmed", "?"), cov.get("candidates_rejected", "?")))
            o.append("")
    o += ["---", "_Generated by bulwark. Static review: it complements, and does not replace, dynamic testing and a human pentest._", ""]
    os.makedirs(out_dir, exist_ok=True)
    md_path = os.path.join(out_dir, "REPORT.draft.md" if invalid else "REPORT.md")
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(o))
    if invalid:
        return md_path, None
    sarif_path = os.path.join(out_dir, "report.sarif")
    with open(sarif_path, "w", encoding="utf-8") as fh:
        json.dump(sarif(fs), fh, indent=2, ensure_ascii=False)
    return md_path, sarif_path


def sarif(findings):
    """Security findings and legal risks go to separate runs so code scanning never mixes them."""
    sec = sarif_run("bulwark", "https://owasp.org/Top10/2025/", [f for f in findings if f["kind"] != "legal"])
    runs = [sec]
    legal = [f for f in findings if f["kind"] == "legal"]
    if legal:
        runs.append(sarif_run("bulwark-legal", "https://github.com/legalize-kr/legalize-kr", legal))
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": runs}


def sarif_run(name, uri, findings):
    rules, results = {}, []
    for f in findings:
        if f.get("status") == "fixed":
            continue  # absent from the upload = closed alert in code scanning
        rid = f.get("cwe") or ("BULWARK-" + f["kind"].upper())
        rules.setdefault(rid, {"id": rid, "name": rid, "shortDescription": {"text": f["title"]},
                               "properties": ({"tags": ["legal", "compliance"]} if f["kind"] == "legal" else
                                              {"security-severity": SEV_SCORE[f["severity"]], "tags": ["security", f["kind"]]})})
        loc = f["location"]
        region = {"startLine": int(loc["line"])} if str(loc.get("line", "")).isdigit() else {}
        fp = hashlib.sha256(("%s|%s|%s|%s" % (loc.get("file"), rid, loc.get("symbol", ""), f["title"])).encode()).hexdigest()[:32]
        level = {"critical": "error", "high": "error", "medium": "warning"}.get(f["severity"], "note")
        prefix = ""
        if f.get("evidence_status") == "needs_runtime":
            level, prefix = "note", "[needs runtime confirmation] "
        elif is_draft_finding(f):
            level, prefix = "warning", "[draft: not independently verified] "
        results.append({
            "ruleId": rid,
            "level": level,
            "message": {"text": "%s[%s] %s: %s" % (prefix, f["id"], f["title"], (f.get("impact") or f.get("scenario") or "")[:500])},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": loc["file"]}, "region": region}}],
            "partialFingerprints": {"bulwarkFinding/v1": fp},
            "properties": {"severity": f["severity"], "confidence": f["confidence"], "kind": f["kind"],
                           "status": f.get("status", "open"), "standards": f.get("standards", []),
                           **{k: f[k] for k in ("evidence_type", "evidence_status", "verification_mode") if f.get(k)},
                           **({"jurisdictions": f.get("jurisdictions", []),
                               "legal_basis": ["%s %s" % (b.get("law", ""), b.get("provision", "")) for b in f.get("legal_basis") or []
                                               if isinstance(b, dict)]} if f["kind"] == "legal" else {})},
            **({"suppressions": [{"kind": "external", "justification": f.get("status")}]}
               if f.get("status") in ("accepted-risk", "false-positive") else {}),
        })
    return {"tool": {"driver": {"name": name, "informationUri": uri, "rules": list(rules.values())}}, "results": results}


# ----------------------------------------------------------------- Codex custom agents
CODEX_PREAMBLE = ("You are running as a Codex custom agent generated from bulwark's agents/{src}. Read files with shell "
                  "commands (rg, sed -n, cat) and never modify, build, install or contact the network. The plugin root is "
                  "{root}. Where these instructions mention Read/Grep/Glob, use the shell equivalents.\n\n")


def toml_str(text):
    """TOML multi-line literal string when safe, else a basic string with escapes."""
    if "'''" not in text:
        return "'''\n" + text + "'''"
    return json.dumps(text, ensure_ascii=False)  # JSON string escapes are valid TOML basic-string escapes


def codex_agents(plugin_root):
    """agents/*.md (Claude format) -> {filename: TOML} for Codex custom agents, keeping one source of instructions."""
    out = {}
    adir = os.path.join(plugin_root, "agents")
    for name in sorted(os.listdir(adir)):
        if not name.endswith(".md"):
            continue
        text = open(os.path.join(adir, name), encoding="utf-8").read()
        m = re.match(r"---\n(.*?)\n---\n(.*)", text, re.S)
        if not m:
            continue
        front, body = m.group(1), m.group(2).strip() + "\n"
        fm = dict(re.findall(r"^(\w[\w-]*):\s*(.*)$", front, re.M))
        agent = "bulwark-" + fm.get("name", name[:-3])
        instructions = CODEX_PREAMBLE.format(src=name, root=plugin_root) + body
        out[agent + ".toml"] = ("# Generated by `bulwark.py codex-agents` from agents/%s - regenerate after updating bulwark.\n"
                                "name = %s\ndescription = %s\nsandbox_mode = \"read-only\"\ndeveloper_instructions = %s\n"
                                % (name, json.dumps(agent), json.dumps(fm.get("description", ""), ensure_ascii=False),
                                   toml_str(instructions)))
    return out


# ----------------------------------------------------------------- run dirs
def init_run(root):
    base = os.path.join(root, ".bulwark")
    run = os.path.join(base, "reports", datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S"))
    os.makedirs(run, exist_ok=True)
    gi = os.path.join(base, ".gitignore")
    if not os.path.exists(gi):
        with open(gi, "w") as fh:
            fh.write("*\n")  # reports describe exploitable weaknesses: keep them out of commits
    return os.path.relpath(run, os.getcwd()) if os.path.abspath(root) == os.getcwd() else os.path.abspath(run)


def latest_findings(root):
    reports = os.path.join(root, ".bulwark", "reports")
    runs = sorted(d for d in (os.listdir(reports) if os.path.isdir(reports) else [])
                  if os.path.isfile(os.path.join(reports, d, "findings.json")))
    return os.path.join(reports, runs[-1], "findings.json") if runs else None


# ----------------------------------------------------------------- cli
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init")
    p.add_argument("root", nargs="?", default=".")
    p = sub.add_parser("latest")
    p.add_argument("root", nargs="?", default=".")
    p = sub.add_parser("inventory")
    p.add_argument("root", nargs="?", default=".")
    p.add_argument("--market", help="published markets, e.g. KR or KR,EU (overrides the signals)")
    p.add_argument("--out")
    p = sub.add_parser("scan")
    p.add_argument("root", nargs="?", default=".")
    p.add_argument("--changed", metavar="REF", help="only files changed vs REF (plus uncommitted/untracked)")
    p.add_argument("--paths", nargs="+", help="only these paths (relative to root)")
    p.add_argument("--exclude", action="append", default=[], help="glob relative to root; repeatable")
    p.add_argument("--max-per-rule", type=int, default=40)
    p.add_argument("--market", help="published markets, e.g. KR or KR,EU (overrides the signals)")
    p.add_argument("--out")
    p = sub.add_parser("codex-agents", help="generate Codex custom-agent TOML files from agents/*.md")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--out", help="write the TOML files into this directory")
    g.add_argument("--install", action="store_true", help="write them to $CODEX_HOME/agents (default ~/.codex/agents)")
    g.add_argument("--project", action="store_true", help="write them to ./.codex/agents (project scope)")
    p = sub.add_parser("render")
    p.add_argument("findings")
    p.add_argument("--out-dir")
    a = ap.parse_args(argv)

    if a.cmd == "init":
        print(init_run(a.root))
        return 0
    if a.cmd == "latest":
        found = latest_findings(a.root)
        if not found:
            print("no .bulwark/reports/*/findings.json under " + os.path.abspath(a.root), file=sys.stderr)
            return 1
        print(found)
        return 0
    if a.cmd == "codex-agents":
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        files = codex_agents(root)
        dest = a.out or (os.path.join(os.environ.get("CODEX_HOME") or os.path.expanduser("~/.codex"), "agents") if a.install else
                         os.path.join(os.getcwd(), ".codex", "agents") if a.project else None)
        if not dest:
            for n, t in files.items():
                print("# ---- %s\n%s" % (n, t))
            return 0
        os.makedirs(dest, exist_ok=True)
        for n, t in files.items():
            with open(os.path.join(dest, n), "w", encoding="utf-8") as fh:
                fh.write(t)
            print(os.path.join(dest, n))
        return 0
    if a.cmd == "render":
        with open(a.findings, encoding="utf-8") as fh:
            doc = json.load(fh)
        try:
            errs = validate(doc)
        except (AttributeError, TypeError, KeyError, ValueError) as e:  # wrong shapes (string evidence, list rows...)
            errs = ["unexpected structure (%s: %s); compare with references/report-schema.md" % (type(e).__name__, e)]
        if errs:
            print("findings.json is invalid:\n  " + "\n  ".join(errs), file=sys.stderr)
            try:
                draft, _ = render(doc, a.out_dir or os.path.dirname(os.path.abspath(a.findings)), invalid=errs)
                print("draft kept: %s (not a final report)" % draft, file=sys.stderr)
            except Exception as e:  # the draft is best effort; the validation errors above are what matters
                print("no draft written (%s: %s)" % (type(e).__name__, e), file=sys.stderr)
            return 1
        try:
            md, sf = render(doc, a.out_dir or os.path.dirname(os.path.abspath(a.findings)))
        except (AttributeError, TypeError, KeyError, ValueError) as e:
            print("findings.json is invalid:\n  unexpected structure (%s: %s); compare with references/report-schema.md"
                  % (type(e).__name__, e), file=sys.stderr)
            return 1
        print(json.dumps({"report": md, "sarif": sf, "findings": len(doc["findings"])}))
        return 0
    try:
        market = parse_market(a.market) if getattr(a, "market", None) is not None else None
    except ValueError as e:
        print("bulwark: %s" % e, file=sys.stderr)
        return 2
    if a.cmd == "inventory":
        res = inventory(a.root, market)
    else:
        only = a.paths
        if a.changed:
            if git(os.path.abspath(a.root), "rev-parse", "--verify", "--quiet", a.changed + "^{commit}") is None:
                print("bulwark scan: --changed %s is not a commit in a git repository here; "
                      "a silent empty diff would look clean, so stopping" % a.changed, file=sys.stderr)
                return 2
            only = sorted(set(only or []) | set(changed_files(os.path.abspath(a.root), a.changed)))
        res = scan(a.root, only, a.exclude, a.max_per_rule, market)
        print("bulwark scan: %d files, %d candidates %s" % (res["files_scanned"], res["candidates_total"], res["by_severity"]), file=sys.stderr)
    data = json.dumps(res, indent=1, ensure_ascii=False)
    if a.out:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(data)
        print(a.out)
        if a.cmd == "scan":
            for c in res["candidates"]:
                print("%-8s %-30s %s:%s%s  %s" % (c["severity"], c["rule"], c["file"], c["line"], " [test]" if c["in_test"] else "",
                                                 c["snippet"][:110]))
    else:
        print(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
