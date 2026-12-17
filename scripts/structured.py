"""Structured-evidence checks for the bulwark scanner (stdlib only).

1. Configuration controls: JSON / YAML / INI / TOML / .properties / .env / web-server .conf settings are flattened to
   key paths, values are normalised (booleans, durations, versions) and each security control is judged on its own:
   password length, token and session lifetimes, refresh rotation, revocation on password change, reset-token reuse,
   privileged MFA, cookie flags, minimum TLS, HSTS, CSP, CORS, caching of personal responses, production debug,
   public storage, backup encryption, release signature checks, exposed unauthenticated consoles. Every candidate
   records the observed key, value and unit, and the baseline it was compared with; passing controls are recorded too.
2. Cross-artifact: personal-data fields collected (forms, data registers, user tables) against the categories the
   privacy notice names — only field names and categories are reported, never values.
3. Third-party license inventories: missing attribution notices and copyleft obligations to review.

Candidates are leads. `environment: "non-production"` marks files that look like QA/dev/local/example config: the
audit must check the effective production configuration before reporting them.
"""
import csv
import io
import json
import re

# ---------------------------------------------------------------- parsing
NON_PROD = re.compile(r"(?i)(^|/)(qa|dev|develop|development|local|staging|stage|sandbox|examples?|samples?|fixtures?|"
                      r"mocks?|test|tests|testing|e2e)(/|$)|[._-](local|dev|development|qa|test|testing|example|sample|staging)\.[a-z0-9]+$"
                      r"|(^|/)(local|dev|development|qa|test|testing|example|sample|staging)\.[a-z0-9]+$")
CONFIG_EXTS = {".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".properties", ".env", ".conf"}
TRUE = {"true", "yes", "on", "1", "enabled", "enable", "required", "always"}
FALSE = {"false", "no", "off", "0", "disabled", "disable", "none", "never", "null", "optional"}


def norm(s):
    return re.sub(r"[^a-z0-9]", "", str(s).lower())


def as_bool(v):
    s = str(v).strip().strip("\"'").lower()
    return True if s in TRUE else False if s in FALSE else None


def flatten_json(text):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    out, cursor = [], {}
    lines = text.splitlines()

    def line_for(key):
        start = cursor.get(key, 0)
        pat = re.compile(r'"%s"\s*:' % re.escape(str(key)))
        for i in range(start, len(lines)):
            if pat.search(lines[i]):
                cursor[key] = i + 1
                return i + 1
        return 1

    def walk(node, path):
        if isinstance(node, dict):
            for k, v in node.items():
                ln = line_for(k)
                if isinstance(v, list) and v and all(not isinstance(x, (dict, list)) for x in v):
                    out.append((path + [str(k)], " ".join(str(x) for x in v), ln))
                    continue
                if isinstance(v, (dict, list)):
                    walk(v, path + [str(k)])
                else:
                    out.append((path + [str(k)], v, ln))
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, path + [str(i)])
    walk(data, [])
    return out


def flatten_lines(text, e):
    """YAML-ish (indented key: value), INI/TOML sections, KEY=value, and web-server directives."""
    out, stack = [], []
    section = []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split(" #")[0].rstrip() if e != ".conf" else raw.rstrip()
        s = line.strip()
        if not s or s.startswith(("#", ";", "//", "- ")) and not s.startswith("- name"):
            continue
        if e == ".conf":
            m = re.match(r"(?i)\s*(?:add_header|more_set_headers\s+[\"']?|header\s+(?:always\s+)?set)\s+[\"']?([\w-]+):?[\"']?\s+(.+?);?$", line)
            if m:
                v = m.group(2).strip().rstrip(";").strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                    v = v[1:-1]  # only the outer quote pair: inner 'unsafe-inline' keeps its quotes
                out.append((["header", m.group(1).lower()], v, i))
                continue
            m = re.match(r"\s*([A-Za-z_][\w.-]*)\s+(.+?);\s*$", line)
            if m:
                out.append(([m.group(1)], m.group(2).strip().strip("\"'"), i))
            continue
        m = re.match(r"\s*\[([^\]]+)\]\s*$", line)
        if m:
            section = [p.strip().strip("\"'") for p in m.group(1).split(".")]
            stack = []
            continue
        m = re.match(r"^(\s*)([\"']?[\w.\-/ ]+?[\"']?)\s*[:=]\s*(.*)$", line)
        if not m:
            continue
        indent, key, val = len(m.group(1)), m.group(2).strip().strip("\"'"), m.group(3).strip()
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if val == "" or val in ("|", ">"):
            stack.append((indent, key))
            continue
        path = section + [k for _, k in stack] + [key]
        out.append((path, val.strip("\"'"), i))
    return out


def flatten(text, e):
    return flatten_json(text) if e == ".json" else flatten_lines(text, e)


UNITS = {"ms": 0.001, "millis": 0.001, "milliseconds": 0.001, "s": 1, "sec": 1, "secs": 1, "second": 1, "seconds": 1,
         "m": 60, "min": 60, "mins": 60, "minute": 60, "minutes": 60, "h": 3600, "hr": 3600, "hrs": 3600, "hour": 3600,
         "hours": 3600, "d": 86400, "day": 86400, "days": 86400, "w": 604800, "week": 604800, "weeks": 604800,
         "y": 31536000, "year": 31536000, "years": 31536000}
KEY_UNIT = re.compile(r"(?i)(ms|millis(?:econds)?|seconds?|secs?|minutes?|mins?|hours?|hrs?|days?|weeks?)$")


def parse_duration(key, value):
    """Return (seconds, original) or None. Plain numbers need a unit in the key (ttl_hours, expiresInSeconds)."""
    v = str(value).strip().strip("\"'").lower()
    m = re.fullmatch(r"p(?:(\d+)y)?(?:(\d+)m)?(?:(\d+)w)?(?:(\d+)d)?(?:t(?:(\d+)h)?(?:(\d+)m)?(?:(\d+(?:\.\d+)?)s)?)?", v)
    if m and v != "p" and any(m.groups()):
        y, mo, w, d, h, mi, s = (float(x or 0) for x in m.groups())
        return y * 31536000 + mo * 2592000 + w * 604800 + d * 86400 + h * 3600 + mi * 60 + s, value
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([a-z]+)", v)
    if m and m.group(2) in UNITS:
        return float(m.group(1)) * UNITS[m.group(2)], value
    if re.fullmatch(r"\d+(?:\.\d+)?", v):
        k = KEY_UNIT.search(str(key))
        if k:
            u = k.group(1).lower()
            u = u if u in UNITS else u.rstrip("s") if u.rstrip("s") in UNITS else {"millis": "ms"}.get(u, u)
            if u in UNITS:
                return float(v) * UNITS[u], value
    return None


def human(seconds):
    for unit, n in (("days", 86400), ("hours", 3600), ("minutes", 60)):
        if seconds >= n and seconds % n == 0:
            return "%d %s" % (seconds // n, unit)
    return "%g seconds" % seconds


# ---------------------------------------------------------------- configuration controls
# rule dicts, built from the scanner's mk() by init_rules()
PW_LEN = ROTATION = REVOKE = RESET_REUSE = MFA = HSTS = BACKUP_ENC = SIG = GATE = DEBUG = None
PUBLIC_STORE = PUBLIC_STORE_REVIEW = TLS_MIN = CSP = FRAMING = CORS = CACHE_PUBLIC = CONSOLE_OPEN = CONSOLE_REVIEW = None
EXPIRY_ZERO = COOKIE_SECURE = COOKIE_HTTPONLY = COOKIE_SAMESITE = NOTICE_GAP = LIC_NOTICE = LIC_COPYLEFT = None
LIFETIME = {}
SENSITIVE_BUCKET = re.compile(r"(?i)customer|user|member|private|doc|export|backup|upload|invoice|kyc|report|receipt|"
                              r"order|pii|support|ticket|statement|record|attachment|identity")
PUBLIC_BUCKET = re.compile(r"(?i)public|asset|static|product|image|img|cdn|media|catalog|logo|marketing|site|web")
PERSONAL_PATH = re.compile(r"(?i)account|/me\b|profile|user|order|cart|checkout|session|wallet|billing|invoice")
PROD_FILE = re.compile(r"(?i)(^|[/._-])(prod|production|release|live|deploy)([/._-]|$)")


def check_config(rel, e, text, out, passed, cand, mk):
    if e not in CONFIG_EXTS and not rel.lower().endswith((".conf", ".nginx", ".htaccess")):
        return
    items = flatten(text, e)
    if not items:
        return
    env = "non-production" if NON_PROD.search(rel) else None
    groups = {}
    for path, val, ln in items:
        groups.setdefault(tuple(path[:-1]), []).append((path, val, ln))

    def emit(rule, path, val, ln, baseline, **extra):
        obs = {"key": ".".join(path), "value": str(val)[:80]}
        obs.update({k: v for k, v in extra.items() if k in ("seconds", "unit")})
        c = cand(rule, rel, ln, "%s = %s" % (".".join(path), str(val)[:80]), control=rule["id"].replace("config-", ""),
                 observed=obs, baseline=baseline, evidence_type="effective_config",
                 **({"environment": env, "confidence": "low"} if env else {}))
        out.append(c)

    def ok(control, path, val, ln, note):
        if len(passed) < 200:
            passed.append({"control": control, "file": rel, "line": ln, "observed": "%s = %s" % (".".join(path), str(val)[:60]),
                           "note": note})

    cors_origin, cors_cred = None, None
    for path, val, ln in items:
        key, ctx = norm(path[-1]), norm(".".join(path))
        sval = str(val).strip().strip("\"'")
        b = as_bool(val)
        # password minimum length
        if re.search(r"minlen|minimumlength|minlength|minchars|minimumchars", key) and re.search(r"password|passwd|pwd|passphrase", ctx):
            if re.fullmatch(r"\d+", sval):
                if int(sval) < 8:
                    emit(PW_LEN, path, val, ln, "at least 8 characters (OWASP ASVS / NIST SP 800-63B minimum); longer if "
                                               "passwords are the only factor", unit="characters")
                else:
                    ok("password-min-length", path, val, ln, "meets the 8-character minimum")
            continue
        # lifetimes
        if re.search(r"ttl|lifetime|expir|expiresin|maxage|duration|validity|timeout|lifespan", key) and \
                re.search(r"token|session|jwt|refresh|access|cookie|auth|reset|otp|link|export|share|presign|url|download", ctx) and \
                not re.search(r"log|audit|retention|archive|backup|cache|metric|history", ctx):
            if re.fullmatch(r"0+(\.0+)?\s*[a-z]*", sval.lower()) and re.search(r"export|share|presign|link|url|download", ctx):
                emit(EXPIRY_ZERO, path, val, ln, "a bounded expiry; 0 means 'never' in some systems and 'default' in others "
                                                 "— check this system's semantics before reporting")
                continue
            d = parse_duration(path[-1], val)
            if d is None:
                continue
            secs = d[0]
            kind_t = ("reset" if re.search(r"reset|recover|otp|verif|magiclink", ctx) else
                      "refresh" if "refresh" in ctx else
                      "access" if re.search(r"access|jwt|idtoken|bearer", ctx) else
                      "session")
            limit = {"access": 3600, "refresh": 90 * 86400, "session": 30 * 86400, "reset": 3600}[kind_t]
            if "idle" in ctx and kind_t == "session":
                limit = 86400
            if secs > limit:
                emit(LIFETIME[kind_t], path, val, ln, "%s token/session lifetime of at most %s (bulwark baseline; adjust to the "
                                                      "product's risk)" % (kind_t, human(limit)), seconds=secs, unit=human(secs))
            else:
                ok("%s-lifetime" % kind_t, path, val, ln, "within %s" % human(limit))
            continue
        if b is not None:
            if re.search(r"rotat", key) and "refresh" in ctx:
                (emit(ROTATION, path, val, ln, "refresh tokens rotated on use, reuse detected") if b is False else
                 ok("refresh-rotation", path, val, ln, "rotation on"))
                continue
            if re.search(r"(revoke|invalidate|terminate|logout|signout)", key) and re.search(r"password|credential|pwd", ctx):
                (emit(REVOKE, path, val, ln, "sessions and refresh tokens revoked when the password changes") if b is False else
                 ok("revoke-on-password-change", path, val, ln, "revocation on"))
                continue
            if "reset" in ctx and re.search(r"reusable|multiuse|reuse", key):
                (emit(RESET_REUSE, path, val, ln, "single-use reset credentials") if b is True else
                 ok("reset-single-use", path, val, ln, "single use"))
                continue
            if "reset" in ctx and re.search(r"singleuse|onetime|oneuse|consumeonuse", key):
                (emit(RESET_REUSE, path, val, ln, "single-use reset credentials") if b is False else
                 ok("reset-single-use", path, val, ln, "single use"))
                continue
            if re.search(r"mfa|2fa|twofactor|totp|otp|webauthn|passkey", key + ctx) and re.search(r"admin|privileged|staff|operator|root|superuser", ctx):
                (emit(MFA, path, val, ln, "mandatory MFA for privileged accounts") if b is False else
                 ok("privileged-mfa", path, val, ln, "MFA required"))
                continue
            if re.search(r"hsts|stricttransport", key + ctx) and re.search(r"enabled?|hsts|stricttransport", key):
                (emit(HSTS, path, val, ln, "HSTS enabled with a long max-age on HTTPS hosts") if b is False else
                 ok("hsts", path, val, ln, "HSTS on"))
                continue
            if re.search(r"backup|snapshot|archive", ctx) and re.search(r"encrypt", key):
                (emit(BACKUP_ENC, path, val, ln, "backups encrypted at rest") if b is False else
                 ok("backup-encryption", path, val, ln, "encrypted"))
                continue
            if re.search(r"(verify|check|validate|require)(release)?(signature|signing|signed|provenance|attestation)|signatureverif", key) \
                    or (re.search(r"signature|signing|provenance", ctx) and re.search(r"verify|check|validate|required|enforce", key)):
                (emit(SIG, path, val, ln, "release artifacts' signatures verified before deploy") if b is False else
                 ok("release-signature", path, val, ln, "verification on"))
                continue
            if re.search(r"skip(signature|signing|verification)|insecureskipverify", key) and b is True:
                emit(SIG, path, val, ln, "release artifacts' signatures verified before deploy")
                continue
            if re.search(r"(allow|ignore|permit)(high|critical)|failon(high|critical|severity)|blockon(high|critical)|breakbuild", key):
                bad = b is True if re.search(r"allow|ignore|permit", key) else b is False
                (emit(GATE, path, val, ln, "high/critical findings block the release unless an exception is recorded") if bad else
                 ok("release-gate", path, val, ln, "high findings block"))
                continue
            if re.fullmatch(r"debug|debugmode|stacktraces?|showerrors|exposeerrors|verboseerrors|detailederrors|devmode", key) and b is True:
                if not env and (PROD_FILE.search(rel) or any(norm(p) in ("prod", "production", "release", "live") for p in path)):
                    emit(DEBUG, path, val, ln, "debug and stack traces off in production")
                continue
        # public storage
        if re.search(r"^(public|publicread|publicaccess|acl|visibility|access|cannedacl|anonymousread|allusers)$", key) and \
                "publishconfig" not in ctx and (re.search(r"^(publicread|publicaccess|acl|cannedacl|anonymousread|allusers)$", key)
                                                or re.search(r"bucket|storage|s3|blob|container|gcs|cdn|files?|uploads?|exports?|documents?", ctx)):
            pub = b is True or re.search(r"(?i)public[-_ ]?read|^public$|allusers|anonymous", sval)
            if pub:
                name = " ".join(str(x) for x in path[:-1]) + " " + " ".join(
                    str(v) for p, v, _ in groups.get(tuple(path[:-1]), []) if norm(p[-1]) in ("name", "bucket", "id", "purpose", "contents"))
                if SENSITIVE_BUCKET.search(name):
                    emit(PUBLIC_STORE, path, val, ln, "private storage for customer data; signed, expiring URLs for sharing")
                elif PUBLIC_BUCKET.search(name):
                    ok("public-storage", path, val, ln, "public bucket holds public assets by name/purpose — confirm contents")
                else:
                    emit(PUBLIC_STORE_REVIEW, path, val, ln, "public only for public assets")
            continue
        # headers and web-server values
        if re.search(r"(min|minimum)(tls|ssl)?(version|protocol)|tlsmin|sslprotocols?|minprotocolversion|tlsversion", key):
            if re.search(r"(?i)\b(ssl\s?v?[23]|tls\s?v?1(\.0)?|tls1_0|tls1_1|tls\s?v?1\.1|^1(\.0)?$|^1\.1$)\b", sval) and not re.search(r"1\.[23]", sval.split()[0] if sval.split() else sval):
                emit(TLS_MIN, path, val, ln, "TLS 1.2 or later")
            elif re.search(r"1\.[23]", sval):
                ok("tls-min-version", path, val, ln, "TLS 1.2+")
            continue
        if key in ("stricttransportsecurity",) and re.search(r"max-age\s*=\s*0\b", sval):
            emit(HSTS, path, val, ln, "HSTS with a long max-age on HTTPS hosts")
            continue
        if key == "contentsecuritypolicy":
            raw = str(val).strip()  # keep the quotes: CSP keywords are quoted ('unsafe-inline')
            dirs = {d.strip().split()[0].lower(): d for d in raw.split(";") if d.strip()}
            script = dirs.get("script-src") or dirs.get("default-src") or ""
            if re.search(r"'unsafe-inline'|'unsafe-eval'|\s\*(?:\s|$)", script):
                emit(CSP, path, val, ln, "no 'unsafe-inline'/'unsafe-eval' or wildcard script sources; nonces or hashes instead")
            if re.search(r"frame-ancestors\s+\*", raw):
                emit(FRAMING, path, val, ln, "frame-ancestors 'self' (or an allowlist) for pages with user actions")
            continue
        if key == "xframeoptions" and re.search(r"(?i)allowall|allow-from\s+\*", sval):
            emit(FRAMING, path, val, ln, "X-Frame-Options DENY/SAMEORIGIN or CSP frame-ancestors")
            continue
        if key in ("accesscontrolalloworigin", "alloworigin", "allowedorigins", "corsorigin", "origin", "origins") and re.search(r"cors|origin|header", ctx + key):
            if re.fullmatch(r"\*|true|\$http_origin|\$origin|reflect|request\.origin", sval.strip()) or "$http_origin" in sval:
                cors_origin = (path, val, ln)
            continue
        if key in ("accesscontrolallowcredentials", "allowcredentials", "credentials") and as_bool(val) is True:
            cors_cred = (path, val, ln)
            continue
        if key == "cachecontrol" and re.search(r"(?i)\bpublic\b", sval) and PERSONAL_PATH.search(".".join(path) + " " + rel):
            emit(CACHE_PUBLIC, path, val, ln, "personalised responses sent with Cache-Control: private, no-store")
            continue
        if re.fullmatch(r"auth|authentication|requireauth|authrequired|authenticated|login|loginrequired|protected|accesscontrol", key) \
                and (b is False or sval.lower() in ("none", "public", "anonymous")):
            if re.search(r"dashboard|admin|internal|console|support|ops|metrics|monitor|grafana|kibana|backoffice", ctx + " " + rel.lower()):
                exposed = any(norm(p[-1]) in ("public", "internetfacing", "exposed", "external", "ingress", "publicaccess")
                              and as_bool(v) is True for p, v, _ in groups.get(tuple(path[:-1]), []))
                emit(CONSOLE_OPEN if exposed else CONSOLE_REVIEW, path, val, ln,
                     "admin and internal consoles require authentication and are not internet-facing")
            continue
    if cors_origin and cors_cred:
        p, v, ln = cors_origin
        emit(CORS, p, v, ln, "an explicit origin allowlist when credentials are allowed")
    # cookie flags per object
    for parent, members in groups.items():
        pctx = norm(".".join(parent))
        if not re.search(r"cookie|session", pctx):
            continue
        vals = {norm(p[-1]): (p, v, ln) for p, v, ln in members}
        sec = vals.get("secure")
        if sec and as_bool(sec[1]) is False:
            emit(COOKIE_SECURE, *sec, "Secure on session cookies")
        ho = vals.get("httponly")
        if ho and as_bool(ho[1]) is False:
            emit(COOKIE_HTTPONLY, *ho, "HttpOnly on session cookies")
        ss = vals.get("samesite")
        if ss and str(ss[1]).strip("\"'").lower() == "none" and not (sec and as_bool(sec[1]) is True):
            emit(COOKIE_SAMESITE, *ss, "SameSite=None only together with Secure (browsers reject it otherwise)")


def init_rules(mk):
    """Build the rule dicts with the scanner's own mk() (keeps one rule shape across modules)."""
    g = globals()
    g["PW_LEN"] = mk("config-password-min-length", "Password minimum length below 8 characters", "medium", "high", "CWE-521", "A07:2025")
    g["LIFETIME"] = {
        "access": mk("config-access-token-lifetime", "Access token lifetime longer than 1 hour", "medium", "medium", "CWE-613", "A07:2025"),
        "refresh": mk("config-refresh-token-lifetime", "Refresh token lifetime longer than 90 days", "low", "medium", "CWE-613", "A07:2025", "hardening"),
        "session": mk("config-session-lifetime", "Session lifetime longer than the baseline", "low", "medium", "CWE-613", "A07:2025", "hardening"),
        "reset": mk("config-reset-token-lifetime", "Reset / verification credential valid longer than 1 hour", "medium", "medium", "CWE-640", "A07:2025"),
    }
    g["ROTATION"] = mk("config-refresh-rotation-off", "Refresh token rotation disabled", "medium", "high", "CWE-613", "A07:2025")
    g["REVOKE"] = mk("config-no-revoke-on-password-change", "Sessions survive a password change", "medium", "high", "CWE-613", "A07:2025")
    g["RESET_REUSE"] = mk("config-reset-token-reusable", "Password-reset credential can be reused", "medium", "high", "CWE-640", "A07:2025")
    g["MFA"] = mk("config-privileged-mfa-off", "MFA not required for privileged accounts", "medium", "high", "CWE-308", "A07:2025")
    g["HSTS"] = mk("config-hsts-off", "HSTS disabled", "low", "high", "CWE-319", "A02:2025", "hardening")
    g["BACKUP_ENC"] = mk("config-backup-unencrypted", "Backups not encrypted at rest", "medium", "high", "CWE-311", "A04:2025")
    g["SIG"] = mk("config-release-signature-off", "Release signature verification disabled", "medium", "high", "CWE-347", "A08:2025")
    g["GATE"] = mk("config-release-gate-off", "High-severity scan findings do not block the release", "low", "medium", "CWE-1357", "A08:2025", "hardening")
    g["DEBUG"] = mk("config-production-debug", "Debug / detailed errors enabled in production configuration", "medium", "medium", "CWE-489", "A02:2025")
    g["PUBLIC_STORE"] = mk("config-public-sensitive-storage", "Storage holding customer data is publicly readable", "high", "medium", "CWE-552", "A01:2025")
    g["PUBLIC_STORE_REVIEW"] = mk("config-public-storage-review", "Publicly readable storage — contents unknown", "medium", "low", "CWE-552", "A01:2025", "review")
    g["TLS_MIN"] = mk("config-obsolete-tls", "Obsolete minimum TLS version allowed", "medium", "high", "CWE-326", "A04:2025")
    g["CSP"] = mk("config-weak-csp", "Content-Security-Policy allows inline/eval or wildcard scripts", "medium", "high", "CWE-693", "A02:2025", "hardening")
    g["FRAMING"] = mk("config-framing-allowed", "Pages may be framed by any site", "medium", "high", "CWE-1021", "A02:2025", "hardening")
    g["CORS"] = mk("config-cors-credentials-any-origin", "Any/reflected origin allowed together with credentials", "high", "medium", "CWE-942", "A02:2025")
    g["CACHE_PUBLIC"] = mk("config-personal-response-public-cache", "Personalised responses marked publicly cacheable", "medium", "medium", "CWE-525", "A02:2025")
    g["CONSOLE_OPEN"] = mk("config-console-no-auth-exposed", "Internet-facing admin/internal console without authentication", "critical", "medium", "CWE-306", "A01:2025")
    g["CONSOLE_REVIEW"] = mk("config-console-no-auth", "Admin/internal console configured without authentication", "medium", "low", "CWE-306", "A01:2025", "review")
    g["EXPIRY_ZERO"] = mk("config-expiry-zero", "Expiry set to 0 — meaning depends on the system", "low", "low", "CWE-613", "A01:2025", "review")
    g["COOKIE_SECURE"] = mk("config-cookie-not-secure", "Session cookie without Secure", "medium", "high", "CWE-614", "A07:2025")
    g["COOKIE_HTTPONLY"] = mk("config-cookie-not-httponly", "Session cookie readable by scripts (HttpOnly off)", "medium", "high", "CWE-1004", "A07:2025")
    g["COOKIE_SAMESITE"] = mk("config-cookie-samesite-none-insecure", "SameSite=None without Secure", "low", "high", "CWE-1275", "A07:2025", "hardening")
    g["NOTICE_GAP"] = mk("legal-notice-field-gap", "Personal-data fields collected that the privacy notice does not name", "medium", "medium", "", "LEGAL",
                         "legal", "The notice must name the items processed: KR PIPA 30(1)8 with 시행령 31(1)1, and 15(2)2 at consent; "
                         "US-CA CCPA 1798.100(a)(1) (categories at or before collection).", ["KR", "US-CA"])
    g["LIC_NOTICE"] = mk("license-notice-missing", "Third-party component used without the attribution/notice its license requires", "medium", "medium",
                         "", "LICENSE", "legal", "MIT/BSD/Apache/CC BY require the copyright and license notice to travel with the work.",
                         ["LICENSE"])
    g["LIC_COPYLEFT"] = mk("license-copyleft-review", "Copyleft component: distribution obligations not documented", "low", "low", "", "LICENSE",
                           "legal", "GPL/AGPL/LGPL/MPL duties depend on distribution and linking — conditional until those facts are known.",
                           ["LICENSE"])


# ---------------------------------------------------------------- cross-artifact: notice vs collected fields
CATS = {  # category: (words in a notice, field-name pattern)
    "email": (r"e-?mail|이메일|메일\s?주소", r"e-?mail"),
    "phone": (r"phone|mobile|휴대\s?(폰|전화)|전화\s?번호|연락처|telephone", r"phone|mobile|^tel|msisdn|cellular"),
    "name": (r"\bnames?\b|이름|성명|full name", r"^(full_?|first_?|last_?|real_?)?name$|^(first|last|given|family)_?name$"),
    "address": (r"address|주소|배송지|postal", r"addr|street|zip|postal|postcode"),
    "birthdate": (r"birth|생년월일|생일|date of birth|\bage\b|나이", r"birth|dob$|^age$"),
    "gender": (r"gender|\bsex\b|성별", r"gender|^sex$"),
    "location": (r"location|위치|gps|geoloc", r"location|latitude|longitude|^lat$|^lng$|^lon$|geo"),
    # notice side: not "회사"/"company" — notices use them for the operator itself ("회사는 …을 수집합니다")
    "employment": (r"employer|employment|occupation|job title|workplace|place of work|직장|직업|근무처|재직", r"employ|occupation|company|job|workplace"),
    "national_id": (r"resident registration|주민\s?(등록)?\s?번호|national id|social security|ssn", r"rrn|jumin|ssn|national_?id|resident_?(reg|no|num)"),
    "payment": (r"card|payment|결제|카드|계좌|bank", r"card_?(number|no|num)|^pan$|iban|account_?(number|no)|bank_?account"),
    "device": (r"ip address|device|ip\s?주소|기기|advertising id|광고\s?식별자", r"^ip$|ip_?addr|device_?id|idfa|gaid|adid|advertising_?id"),
    "health": (r"health|건강|medical|의료", r"health|heart|blood|diagnos|medical|symptom"),
}
NOT_PERSONAL = re.compile(r"(?i)password|passwd|csrf|token|_token|captcha|agree|terms|consent|marketing|submit|remember|"
                          r"^q$|search|coupon|quantity|qty|redirect|next")
NOTICE_FILE = re.compile(r"(?i)(privacy[-_ ]?(policy|notice|statement)|^privacy\.|처리\s?방침|개인정보|datenschutz|confidentialit|privacidad)")
REGISTER_FILE = re.compile(r"(?i)(collection|data[-_ ]?(map|inventory|register|catalog)|ropa|processing[-_ ]?record|fields?)")


def notice_facts(rel, base, e, text, facts):
    """Collect privacy-notice text and personal-data fields (names only)."""
    low = rel.lower()
    if NOTICE_FILE.search(base) and e in (".md", ".html", ".htm", ".ejs", ".txt", ".hbs", ".njk", ".jinja", ".erb") or \
            (NOTICE_FILE.search(base) and re.search(r"(?i)policy|notice|방침", base) and e in (".vue", ".jsx", ".tsx")):
        facts.setdefault("notices", []).append((rel, text))
        return
    if e == ".csv" and REGISTER_FILE.search(base):
        try:
            rows = list(csv.reader(io.StringIO(text)))
        except csv.Error:
            return
        if not rows:
            return
        head = [norm(h) for h in rows[0]]
        col = next((i for i, h in enumerate(head) if h in ("field", "fieldname", "column", "dataitem", "item", "항목", "attribute", "name")), None)
        if col is None:
            return
        for n, r in enumerate(rows[1:], 2):
            if col < len(r) and r[col].strip():
                facts.setdefault("fields", []).append((r[col].strip(), rel, n))
        return
    if re.search(r"(^|/)(test|tests|spec|__tests__)(/|$)", low):
        return
    if e in (".html", ".htm", ".ejs", ".hbs", ".njk", ".jinja", ".jinja2", ".vue", ".jsx", ".tsx", ".erb", ".twig"):
        for n, line in enumerate(text.splitlines(), 1):
            for m in re.finditer(r"<(?:input|select|textarea)\b[^>]*\bname\s*=\s*[\"']([\w\[\].-]+)[\"']", line, re.I):
                facts.setdefault("fields", []).append((m.group(1), rel, n))
    if e == ".sql":
        for m in re.finditer(r"(?is)create\s+table\s+(?:if\s+not\s+exists\s+)?[\"`]?(?:\w+\.)?(users?|members?|customers?|accounts?|profiles?)[\"`]?\s*\((.*?)\);", text):
            start = text.count("\n", 0, m.start()) + 1
            for col in re.findall(r"(?m)^\s*[\"`]?(\w+)[\"`]?\s+\w+", m.group(2)) or re.findall(r"[\"`]?(\w+)[\"`]?\s+[A-Za-z]+[^,]*", m.group(2)):
                facts.setdefault("fields", []).append((col, rel, start))
    if e in (".js", ".ts", ".mjs", ".cjs", ".py"):
        for n, line in enumerate(text.splitlines(), 1):
            m = re.search(r"CREATE TABLE[^(]*\b(users?|members?|customers?|accounts?|profiles?)\b[^(]*\((.*)\)", line, re.I)
            if m:
                for col in re.findall(r"(\w+)\s+(?:INTEGER|TEXT|VARCHAR|INT|BOOLEAN|DATE|REAL|BLOB)", m.group(2), re.I):
                    facts.setdefault("fields", []).append((col, rel, n))


def check_notice_gap(facts, out, passed, cand):
    notices, fields = facts.get("notices") or [], facts.get("fields") or []
    if not notices or not fields:
        return
    limit_re = re.compile(r"(?i)\bonly\b|solely|limited to|만\s?수집|외에는|이외")
    notice_rel, notice_text = next(((r, t) for r, t in notices if limit_re.search(t)), notices[0])
    ntext = "\n".join(t for _, t in notices).lower()
    found = {}
    for name, rel, line in fields:
        if NOT_PERSONAL.search(name):
            continue
        for cat, (_, field_re) in CATS.items():
            if re.search(field_re, name, re.I):
                found.setdefault(cat, []).append((name, rel, line))
                break
    missing = {c: v for c, v in found.items() if not re.search(CATS[c][0], ntext, re.I)}
    if not missing:
        if found:
            passed.append({"control": "notice-covers-collected-fields", "file": notice_rel, "line": 1,
                           "observed": "categories %s all named in the notice" % ", ".join(sorted(found)), "note": "match"})
        return
    limit = next((i for i, l in enumerate(notice_text.splitlines(), 1) if limit_re.search(l)), None)
    cat, srcs = sorted(missing.items())[0]
    name, rel, line = srcs[0]
    out.append(cand(NOTICE_GAP, rel, line, "notice %s omits: %s" % (notice_rel, ", ".join(sorted(missing))),
                    evidence_type="cross_artifact", notice={"file": notice_rel, "limiting_line": limit},
                    missing=[{"category": c, "fields": sorted({n for n, _, _ in v}), "collected_at": "%s:%d" % (v[0][1], v[0][2])}
                             for c, v in sorted(missing.items())],
                    covered=sorted(set(found) - set(missing))))


# ---------------------------------------------------------------- license inventories
LICENSE_FILE = re.compile(r"(?i)(third[-_ ]?party|licen[cs]e[-_ ]?(inventory|list|report|summary)|notices?[-_ ]?(inventory|list))")
COPYLEFT = re.compile(r"(?i)\b(a?gpl|lgpl|mpl|epl|eupl|cddl|osl|copyleft)")
PERMISSIVE = re.compile(r"(?i)\b(mit|bsd|apache|isc|cc[- ]?by|zlib|unlicense|0bsd|boost)")


def check_licenses(rel, base, e, text, out, passed, cand):
    if e != ".csv" or not LICENSE_FILE.search(base):
        return
    try:
        rows = list(csv.reader(io.StringIO(text)))
    except csv.Error:
        return
    if len(rows) < 2:
        return
    head = [norm(h) for h in rows[0]]
    lic = next((i for i, h in enumerate(head) if "licen" in h), None)
    name = next((i for i, h in enumerate(head) if h in ("name", "component", "package", "library", "asset", "dependency")), 0)
    note = next((i for i, h in enumerate(head) if re.search(r"notice|attribution|credit|included|shipped", h)), None)
    if lic is None:
        return
    for n, r in enumerate(rows[1:], 2):
        if lic >= len(r):
            continue
        comp = r[name] if name < len(r) else "?"
        if COPYLEFT.search(r[lic]):
            out.append(cand(LIC_COPYLEFT, rel, n, "%s: %s" % (comp, r[lic]), component=comp, license=r[lic].strip()))
        elif PERMISSIVE.search(r[lic]):
            nv = as_bool(r[note]) if note is not None and note < len(r) else None
            if note is not None and nv is False:
                out.append(cand(LIC_NOTICE, rel, n, "%s: %s, notice=%s" % (comp, r[lic], r[note]), component=comp, license=r[lic].strip()))
            elif nv is True:
                passed.append({"control": "license-notice", "file": rel, "line": n, "observed": "%s: %s" % (comp, r[lic]),
                               "note": "notice recorded as included"})
