"""Bulwark detection rules (data only).

Every match is a *candidate*, never a finding: the audit skill must trace and
verify it before it is reported. Severity/confidence here are starting hints.

Fields: id, title, re, exts (None = any text file), names (filename globs),
sev, conf, cwe, std, kind (vulnerability|hardening|entrypoint|review|legal), hint,
skip_if (file-level regex: skip the whole file when it matches), secret,
juris (legal rules: jurisdictions/platforms whose rules the lead concerns; see references/legal.md).
"""
import re

JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"}
PY = {".py"}
GO = {".go"}
JAVA = {".java"}
KT = {".kt", ".kts"}
SWIFT = {".swift"}
OBJC = {".m", ".mm", ".h"}
PHP = {".php"}
RB = {".rb", ".erb", ".rake"}
CS = {".cs", ".cshtml"}
DART = {".dart"}
TPL = {".html", ".htm", ".ejs", ".hbs", ".handlebars", ".mustache", ".jinja", ".jinja2", ".j2",
       ".njk", ".twig", ".erb", ".cshtml", ".vue", ".svelte", ".liquid", ".pug", ".jsx", ".tsx"}
JVM = JAVA | KT
MOBILE = SWIFT | OBJC | JVM | DART | JS
SERVER = JS | PY | GO | JVM | PHP | RB | CS
CODE = SERVER | SWIFT | OBJC | DART
YAML = {".yml", ".yaml"}

# Words that mark a value as sensitive when they appear in a key or log line.
SENS = r"(?:password|passwd|secret|token|jwt|session|api_?key|apikey|auth|credential|private_?key|pin\b|otp)"
# Common ways a web handler receives attacker-controlled input.
TAINT = (r"(?:req\.(?:query|params|body|files?|headers|cookies)|request\.(?:args|form|values|files|GET|POST|"
         r"json|data|query_params|cookies|headers)|params\[|\$_(?:GET|POST|REQUEST|FILES|COOKIE)|"
         r"r\.URL\.Query|r\.FormValue|c\.(?:Query|Param|PostForm)|ctx\.(?:query|params|request\.body))")


def R(id, title, pattern, exts=None, sev="medium", conf="medium", cwe="", std="", kind="vulnerability",
      hint="", names=None, skip_if=None, secret=False, flags=0, line_unless=None, juris=None, once_per_file=False):
    return {
        "juris": juris, "once_per_file": once_per_file,
        "id": id, "title": title, "re": re.compile(pattern, flags), "exts": exts, "names": names,
        "sev": sev, "conf": conf, "cwe": cwe, "std": std, "kind": kind, "hint": hint,
        "skip_if": re.compile(skip_if) if skip_if else None, "secret": secret,
        "line_unless": re.compile(line_unless) if line_unless else None,
    }


# A SQL string that uses placeholders and is followed by a separate params argument: interpolation on the
# rest of the line builds the *value*, not the statement (e.g. `LIKE ?', [`%${q}%`]`).
BOUND_PARAMS = r"(\?|\$\d|:[A-Za-z_]\w*|%s)[^'\"`]*['\"`]\s*,\s*[\[({]"


I = re.IGNORECASE

SECRET_RULES = [
    R("secret-aws-access-key", "AWS access key id", r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16})\b",
      sev="critical", conf="high", cwe="CWE-798", std="A04:2025", secret=True,
      hint="Rotate in IAM now; load from env/secret manager; purge from git history."),
    R("secret-aws-secret-key", "AWS secret access key", r"(?i)aws.{0,20}secret.{0,20}['\"]([A-Za-z0-9/+=]{40})['\"]",
      sev="critical", conf="high", cwe="CWE-798", std="A04:2025", secret=True),
    R("secret-github-token", "GitHub token", r"\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b",
      sev="critical", conf="high", cwe="CWE-798", std="A04:2025", secret=True),
    R("secret-gitlab-token", "GitLab token", r"\b(glpat-[A-Za-z0-9_-]{20,})\b",
      sev="critical", conf="high", cwe="CWE-798", std="A04:2025", secret=True),
    R("secret-slack", "Slack token / webhook",
      r"\b(xox[abposr]-[A-Za-z0-9-]{10,}|https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+)",
      sev="high", conf="high", cwe="CWE-798", std="A04:2025", secret=True),
    R("secret-stripe-live", "Stripe live secret/restricted key", r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b",
      sev="critical", conf="high", cwe="CWE-798", std="A04:2025", secret=True),
    R("secret-stripe-test", "Stripe test secret key", r"\b(sk_test_[A-Za-z0-9]{20,})\b",
      sev="low", conf="high", cwe="CWE-798", std="A04:2025", secret=True,
      hint="Test-mode key: low impact, but still move it out of source."),
    R("secret-anthropic", "Anthropic API key", r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{20,})",
      sev="critical", conf="high", cwe="CWE-798", std="A04:2025", secret=True),
    R("secret-openai", "OpenAI API key", r"\b(sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,})",
      sev="critical", conf="high", cwe="CWE-798", std="A04:2025", secret=True),
    R("secret-sendgrid", "SendGrid API key", r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b",
      sev="high", conf="high", cwe="CWE-798", std="A04:2025", secret=True),
    R("secret-google-oauth", "Google OAuth client secret", r"\b(GOCSPX-[A-Za-z0-9_-]{28})\b",
      sev="high", conf="high", cwe="CWE-798", std="A04:2025", secret=True),
    R("secret-fcm-server-key", "Firebase Cloud Messaging legacy server key", r"\b(AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140})\b",
      sev="high", conf="high", cwe="CWE-798", std="A04:2025", secret=True),
    R("secret-private-key", "Private key material",
      r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)",
      sev="critical", conf="high", cwe="CWE-321", std="A04:2025", secret=True),
    R("secret-db-url", "Database/broker URL with embedded password",
      r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?)://[^\s:'\"/@$<{]+:[^\s'\"@/$<{]{3,}@)",
      sev="high", conf="medium", cwe="CWE-798", std="A04:2025", secret=True),
    R("secret-google-api-key", "Google API key (often public by design)", r"\b(AIza[0-9A-Za-z_-]{35})\b",
      sev="info", conf="high", cwe="CWE-798", std="A02:2025", kind="review", secret=True,
      hint="Firebase/Maps client keys are public identifiers: NOT a leak by itself. Verify API/app restrictions "
           "in Google Cloud console and that Firebase Security Rules are strict. Server-only Google keys are a leak."),
]

# Generic "name = 'value'" secrets are matched in code by scanner.generic_secrets() with entropy filtering.

CODE_RULES = [
    # ---------------- Injection (A05) ----------------
    R("sql-interpolation", "SQL statement built with string interpolation/concatenation",
      r"(?i)\b(select\s.+\sfrom|insert\s+into|update\s+[\w.\"`]+\s+set|delete\s+from)\b.*"
      r"(\$\{|\"\s*\+\s*\w|'\s*\+\s*\w|\w\s*\+\s*[\"']|[\"']\s*%\s*[\w(]|\{\w+\}|\\\(|#\{|\.format\(|\$[A-Za-z_])",
      exts=CODE, sev="high", conf="medium", cwe="CWE-89", std="A05:2025", line_unless=BOUND_PARAMS,
      hint="Use parameter binding (?/$1/:name) or the ORM query builder; never interpolate values."),
    R("sql-py-format", "Python DB call with f-string/format/% SQL",
      r"\.(execute|executemany|executescript|raw|extra|text|from_statement)\(\s*(f[\"']|[\"'][^\"']*[\"']\s*(%|\.format\(|\+))",
      exts=PY, sev="high", conf="high", cwe="CWE-89", std="A05:2025"),
    R("sql-js-template", "JS DB call with template literal/concatenated SQL",
      r"\.(query|execute|raw|all|get|run|exec|prepare|each|\$queryRawUnsafe|\$executeRawUnsafe)\(\s*(`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)",
      exts=JS, sev="high", conf="high", cwe="CWE-89", std="A05:2025"),
    R("sql-jvm-go-concat", "JVM/Go/.NET query built by concatenation or Sprintf",
      r"(executeQuery|executeUpdate|execute|prepareStatement|rawQuery|execSQL|createQuery|createNativeQuery|Query|QueryRow|Exec|SqlCommand)\s*\(\s*(fmt\.Sprintf|\"[^\"]*\"\s*\+|\"[^\"]*\$)",
      exts=JVM | GO | CS, sev="high", conf="medium", cwe="CWE-89", std="A05:2025"),
    R("nosql-operator", "NoSQL query object taken straight from request (operator injection)",
      r"\.(find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|countDocuments|aggregate)\(\s*(\{[^}]*:\s*)?" + TAINT,
      exts=JS | PY, sev="high", conf="medium", cwe="CWE-943", std="A05:2025",
      hint="Cast to expected primitive types (String(x)), or use mongo-sanitize / schema validation."),
    R("nosql-where", "MongoDB $where (server-side JS)", r"[\"']?\$where[\"']?\s*:", exts=JS | PY,
      sev="medium", conf="medium", cwe="CWE-943", std="A05:2025"),
    R("cmd-js-exec", "child_process exec with interpolated/concatenated command",
      r"\b(exec|execSync)\(\s*(`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|\w+\s*\+)", exts=JS,
      sev="critical", conf="high", cwe="CWE-78", std="A05:2025",
      hint="Use execFile/spawn with an argument array and no shell; allowlist inputs."),
    R("cmd-js-shell", "spawn/execFile with shell:true", r"(spawn|spawnSync|execFile|execFileSync)\([^)]*shell\s*:\s*true",
      exts=JS, sev="high", conf="medium", cwe="CWE-78", std="A05:2025"),
    R("cmd-py", "Python shell execution", r"\b(os\.system|os\.popen|subprocess\.getoutput|subprocess\.getstatusoutput|commands\.getoutput)\(|subprocess\.\w+\([^)]*shell\s*=\s*True",
      exts=PY, sev="high", conf="medium", cwe="CWE-78", std="A05:2025",
      hint="subprocess.run([...], shell=False) with an argument list."),
    R("cmd-go-shell", "Go exec via shell", r"exec\.Command(Context)?\([^)]*\"(sh|bash|/bin/sh|/bin/bash|cmd|cmd\.exe|powershell)\"",
      exts=GO, sev="high", conf="medium", cwe="CWE-78", std="A05:2025"),
    R("cmd-jvm", "JVM process execution", r"Runtime\.getRuntime\(\)\.exec\(|ProcessBuilder\(", exts=JVM,
      sev="medium", conf="low", cwe="CWE-78", std="A05:2025"),
    R("cmd-php", "PHP shell execution with variable", r"\b(shell_exec|system|passthru|exec|popen|proc_open)\(\s*[^)]*\$",
      exts=PHP, sev="high", conf="medium", cwe="CWE-78", std="A05:2025"),
    R("cmd-ruby", "Ruby shell execution with interpolation", r"(`[^`]*#\{|\b(system|exec|spawn|IO\.popen|Open3\.\w+)\([^)]*#\{|%x\()",
      exts=RB, sev="high", conf="medium", cwe="CWE-78", std="A05:2025"),
    R("code-eval-js", "Dynamic code evaluation (JS)", r"(?<![\w.])eval\(|new\s+Function\(|set(Timeout|Interval)\(\s*[\"'`]|vm\.runIn\w*Context\(|vm\.Script\(",
      exts=JS, sev="high", conf="medium", cwe="CWE-95", std="A05:2025"),
    R("code-eval-py", "Dynamic code evaluation (Python)", r"(?<![\w.])(eval|exec)\(", exts=PY,
      sev="high", conf="medium", cwe="CWE-95", std="A05:2025"),
    R("deser-py", "Unsafe deserialization (Python)",
      r"\b(pickle|cPickle|_pickle|dill|marshal)\.loads?\(|jsonpickle\.decode\(|shelve\.open\(|yaml\.(unsafe_load|full_load)\(|yaml\.load\((?![^)]*Safe)|torch\.load\((?![^)]*weights_only\s*=\s*True)",
      exts=PY, sev="high", conf="medium", cwe="CWE-502", std="A08:2025",
      hint="json / yaml.safe_load / torch.load(weights_only=True); never unpickle untrusted bytes."),
    R("deser-other", "Unsafe deserialization",
      r"new\s+ObjectInputStream\(|XMLDecoder\(|\bunserialize\(|Marshal\.load|YAML\.unsafe_load|BinaryFormatter|NetDataContractSerializer|LosFormatter|TypeNameHandling\.(All|Auto|Objects)|node-serialize|enableDefaultTyping\(",
      exts=JVM | PHP | RB | CS | JS, sev="high", conf="medium", cwe="CWE-502", std="A08:2025"),
    R("ssti-py", "Server-side template built from a string", r"render_template_string\(|jinja2\.Template\(|Template\([^)]*\)\.render\(",
      exts=PY, sev="high", conf="medium", cwe="CWE-1336", std="A05:2025",
      line_unless=r"render_template_string\(\s*[\"'][^\"']*[\"']\s*[,)]",  # constant template, data passed as variables
      hint="Never put user input into the template source; pass it as a context variable."),
    R("ssti-js", "Template compiled from request input", r"(ejs\.render|pug\.render|pug\.compile|Handlebars\.compile|nunjucks\.renderString|_\.template)\(\s*" + TAINT,
      exts=JS, sev="critical", conf="high", cwe="CWE-1336", std="A05:2025"),
    R("autoescape-off", "Template autoescaping disabled", r"autoescape\s*=\s*False|\{%\s*autoescape\s+(false|off)|autoescape\s*:\s*false",
      exts=PY | JS | TPL, sev="medium", conf="medium", cwe="CWE-79", std="A05:2025"),
    R("xxe-enabled", "XML parser with external entities/DTD enabled",
      r"resolve_entities\s*=\s*True|load_dtd\s*=\s*True|no_network\s*=\s*False|LIBXML_NOENT|libxml_disable_entity_loader\(\s*false|noent\s*:\s*true|DtdProcessing\.Parse|XmlResolver\s*=\s*new",
      exts=CODE, sev="high", conf="high", cwe="CWE-611", std="A02:2025"),
    R("xxe-default-parser", "XML parser factory (verify XXE protections)",
      r"(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory)\.newInstance\(|XMLReaderFactory\.createXMLReader",
      exts=JVM, sev="medium", conf="low", cwe="CWE-611", std="A02:2025", kind="review",
      skip_if=r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|SUPPORT_DTD\s*,\s*false|ACCESS_EXTERNAL_DTD"),
    R("xxe-py-stdlib", "Python XML parsing of possibly untrusted input",
      r"^\s*(import\s+(xml\.etree|xml\.dom|xml\.sax|lxml)|from\s+(xml\.etree|xml\.dom|xml\.sax|lxml)(\.\w+)*\s+import)|\b(xml\.etree\.ElementTree|xml\.dom\.minidom|xml\.sax|lxml\.etree)\.(parse|fromstring|XML|parseString)\(",
      exts=PY, sev="low", conf="low", cwe="CWE-611", std="A02:2025", kind="review", skip_if=r"defusedxml",
      hint="Use defusedxml for untrusted XML (entity expansion / XXE with lxml)."),

    # ---------------- Access control / request handling (A01) ----------------
    R("path-traversal", "File system access with request-controlled path",
      r"(readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|sendFile|download|unlink|rmSync|open|send_file|FileResponse|os\.path\.join|path\.join|path\.resolve|File|FileInputStream|FileOutputStream|ReadFile|os\.Open|os\.Create|filepath\.Join|fopen|file_get_contents|file_put_contents|include|require|readfile|Paths\.get)\s*\([^)]*" + TAINT,
      exts=SERVER, sev="high", conf="medium", cwe="CWE-22", std="A01:2025",
      hint="Resolve against a base dir and verify the result stays inside it (realpath + prefix check), or map IDs to files."),
    R("upload-user-filename", "Uploaded file stored under client-supplied filename",
      r"(\.save|\.mv|open|os\.path\.join|path\.join|writeFile\w*|File)\([^)]*\.(filename|originalname|originalFilename|getOriginalFilename\(\))\b",
      exts=SERVER, sev="high", conf="medium", cwe="CWE-22", std="A01:2025", skip_if=r"secure_filename\(",
      hint="Generate a random name server-side; validate type by content; store outside web root."),
    R("ssrf-tainted", "Outbound request to a request-controlled URL (SSRF)",
      r"\b(fetch|axios(\.\w+)?|got(\.\w+)?|request(\.\w+)?|needle(\.\w+)?|superagent\.\w+|https?\.(get|request)|requests\.(get|post|put|patch|delete|head|request)|httpx\.(get|post|request|stream)|urlopen|http\.(Get|Post|NewRequest)|restTemplate\.\w+|curl_init|file_get_contents|URL)\s*\(\s*[^)]*" + TAINT,
      exts=SERVER, sev="high", conf="medium", cwe="CWE-918", std="A01:2025",
      hint="Allowlist hosts/schemes; resolve DNS and block private/link-local/metadata IPs; disable redirects or re-check each hop."),
    R("ssrf-var-url", "Outbound request to a variable URL (check origin of value)",
      r"\b(fetch|axios(\.(get|post|request))?|got|requests\.(get|post|request)|httpx\.(get|post)|urlopen|http\.Get)\(\s*(url|uri|target|endpoint|link|callback\w*|webhook\w*|imageUrl|image_url|src|href)\b",
      exts=SERVER, sev="medium", conf="low", cwe="CWE-918", std="A01:2025", kind="review"),
    R("open-redirect", "Redirect to a request-controlled location",
      r"(redirect|HttpResponseRedirect|RedirectResponse|sendRedirect|Redirect)\s*\(\s*[^)]*(" + TAINT[3:-1] + r"|\bnext\b|returnUrl|return_to|returnTo|redirect_uri|redirectUrl|continue)",
      exts=SERVER, sev="medium", conf="medium", cwe="CWE-601", std="A01:2025",
      hint="Allow only relative paths starting with a single '/' (not '//' or '/\\'), or an allowlist of hosts."),
    R("client-identity-header", "Authorization decided from a client-supplied header",
      r"(?i)(req\.headers\[\s*[\"']x-(role|admin|is-admin|user|user-id|userid|uid|permissions?)[\"']\]|req\.(get|header)\(\s*[\"']x-(role|admin|user-id|uid)|request\.headers\.get\(\s*[\"']x-(role|admin|user-id|uid))",
      exts=SERVER, sev="critical", conf="medium", cwe="CWE-290", std="A01:2025",
      hint="Derive identity/role only from a verified session or token on the server."),
    R("mass-assignment", "Model created/updated directly from request body (mass assignment)",
      r"\.(create|update|insert|insertOne|updateOne|findByIdAndUpdate|findOneAndUpdate|upsert|build|bulkCreate|save|set|merge)\(\s*([^,()]*,\s*)?(\{\s*\.\.\.\s*)?req\.body\s*[,)}]|new\s+\w+\(\s*req\.body\s*\)|Object\.assign\(\s*\w+\s*,\s*req\.body\s*\)|\*\*request\.(json|form|data|get_json\(\))|\.permit!",
      exts=SERVER, sev="high", conf="medium", cwe="CWE-915", std="A01:2025",
      hint="Copy an explicit allowlist of fields (DTO / pick / serializer fields)."),
    R("django-all-fields", "Django ModelForm/Serializer exposing all fields", r"fields\s*=\s*[\"']__all__[\"']",
      exts=PY, sev="medium", conf="low", cwe="CWE-915", std="A01:2025", kind="review"),
    R("proto-pollution", "Deep merge of request data into an object (prototype pollution)",
      r"(_\.merge|_\.mergeWith|_\.defaultsDeep|_\.set|deepmerge|deepMerge|merge|extend)\(\s*[^,]*,\s*" + TAINT,
      exts=JS, sev="high", conf="medium", cwe="CWE-1321", std="A08:2025",
      hint="Reject __proto__/constructor/prototype keys, use Object.create(null) or a schema validator."),
    R("client-trusted-price", "Server uses client-sent price/amount/role",
      r"(req\.body|request\.(json|form|get_json\(\)))(\.|\[\s*[\"'])(price|amount|total|unitPrice|unit_price|discount|balance|isAdmin|is_admin|role)\b",
      exts=SERVER, sev="high", conf="low", cwe="CWE-602", std="A06:2025",
      hint="Look the price up server-side from the catalog; never trust client totals or roles."),

    # ---------------- XSS ----------------
    R("xss-dom-sink", "DOM XSS sink", r"\.(innerHTML|outerHTML)\s*\+?=(?!\s*[\"'`][^$`\"']*[\"'`]\s*;?\s*$)|document\.write(ln)?\(|insertAdjacentHTML\(|\.html\(\s*[^\"')\s]",
      exts=JS | TPL, sev="medium", conf="medium", cwe="CWE-79", std="A05:2025",
      hint="Use textContent / framework binding; if HTML is required, sanitize with DOMPurify."),
    R("xss-framework-raw", "Framework escape hatch for raw HTML",
      r"dangerouslySetInnerHTML|v-html\s*=|bypassSecurityTrust\w+\(|\[innerHTML\]\s*=|\{@html\s",
      exts=JS | TPL, sev="medium", conf="low", cwe="CWE-79", std="A05:2025",
      hint="Only a finding if the value can carry attacker HTML and is not sanitized."),
    R("xss-template-raw", "Unescaped template output",
      r"<%-|<%==|\{\{\{|\|\s*safe\b|\bmark_safe\(|\bMarkup\(|\.html_safe\b|\braw\(|@Html\.Raw\(|th:utext\s*=|!\{",
      exts=TPL | PY | RB | CS, sev="medium", conf="medium", cwe="CWE-79", std="A05:2025"),
    R("xss-reflected", "Request data written straight into a response",
      r"res\.(send|write|end)\([^)]*" + TAINT + r"|echo\s+[^;]*\$_(GET|POST|REQUEST)|make_response\([^)]*request\.(args|form)",
      exts=JS | PHP | PY, sev="high", conf="medium", cwe="CWE-79", std="A05:2025"),

    # ---------------- Authentication / session / crypto (A04, A07) ----------------
    R("password-fast-hash", "Password hashed with a fast hash (MD5/SHA*)",
      r"(?i)(pass(word|wd)?\w*.*\b(md5|sha1|sha256|sha512|createHash|hashlib\.sha\d+|hashlib\.md5|MessageDigest|CC_SHA\d+|CC_MD5|SHA256\.hash)\b|\b(md5|sha1|sha256|sha512|createHash|hashlib\.\w+)\b.*pass(word|wd))",
      exts=CODE, sev="high", conf="medium", cwe="CWE-916", std="A04:2025",
      hint="argon2id (preferred), scrypt, or bcrypt with per-user salt; migrate on next login."),
    R("weak-hash", "Weak hash algorithm (MD5/SHA-1)",
      r"createHash\(\s*[\"'](md5|sha1)[\"']\)|hashlib\.(md5|sha1)\(|MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1)\"|\bCC_(MD5|SHA1)\(|Insecure\.(MD5|SHA1)|DigestUtils\.(md5|sha1)|\bmd5\(|\bsha1\(",
      exts=CODE, sev="low", conf="low", cwe="CWE-328", std="A04:2025", kind="review",
      hint="Fine for non-security checksums; a vulnerability for signatures, tokens, passwords, integrity."),
    R("weak-cipher", "Weak cipher or mode (DES/RC4/ECB/no-IV)",
      r"\b(DES|DESede|TripleDES|RC4|RC2|Blowfish)\b|AES/ECB|MODE_ECB|kCCOptionECBMode|\.ecb\b|createCipher\(|Cipher\.getInstance\(\s*\"AES\"\s*\)",
      exts=CODE, sev="medium", conf="medium", cwe="CWE-327", std="A04:2025",
      hint="AES-GCM / ChaCha20-Poly1305 (AEAD) with a random nonce; CryptoKit/Tink/libsodium on mobile."),
    R("static-iv", "Hard-coded IV/nonce/salt", r"(?i)\b(iv|nonce|salt)\s*[:=]\s*(b?[\"'][^\"']{8,}[\"']|new\s+byte\[\]\s*\{|Buffer\.from\(\s*[\"']|Data\(\s*\[)",
      exts=CODE, sev="medium", conf="low", cwe="CWE-329", std="A04:2025"),
    R("insecure-random", "Non-cryptographic RNG used for a security value",
      r"(?i)^(?=.*(token|secret|passw|otp|nonce|salt|session|reset|api_?key|csrf|verif|invite|coupon)).*(Math\.random\(\)|random\.(random|randint|choice|choices|randrange|getrandbits)\(|new\s+Random\(|\brand\(\)|mt_rand\(|arc4random\(\)\s*%|Random\(\)\.next)",
      exts=CODE, sev="medium", conf="medium", cwe="CWE-338", std="A04:2025",
      hint="crypto.randomBytes / secrets.token_urlsafe / SecureRandom / SecRandomCopyBytes."),
    R("jwt-alg-none", "JWT 'none' algorithm accepted", r"(?i)algorithms?\s*[:=]\s*\[?\s*[\"']none[\"']",
      exts=CODE, sev="critical", conf="high", cwe="CWE-347", std="A07:2025"),
    R("jwt-no-verify", "JWT decoded without signature verification",
      r"verify_signature[\"']?\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False|JWT\.decode\([^)]*,\s*nil\s*,\s*false|ParseUnverified\(|ignoreExpiration\s*:\s*true|getUnverifiedPayload|decodeUnverified",
      exts=CODE, sev="high", conf="medium", cwe="CWE-347", std="A07:2025"),
    R("jwt-decode-js", "jsonwebtoken jwt.decode() (never verifies the signature)", r"\bjwt\.decode\(", exts=JS,
      sev="high", conf="medium", cwe="CWE-347", std="A07:2025",
      hint="jwt.decode() only parses. A finding when its result is used for authentication/authorization; use jwt.verify(token, key, {algorithms:[...]})."),
    R("jwt-literal-secret", "JWT signed/verified with a literal secret",
      r"jwt\.(sign|verify|encode|decode)\([^)]*,\s*[\"'][^\"']{1,}[\"']|(?i:jwt_?secret|secret_?key|signing_?key|token_?secret|session_?secret)[\"']?\]?\s*[:=]\s*[\"'][^\"'$%{<]{1,}[\"']",
      exts=CODE, sev="high", conf="medium", cwe="CWE-798", std="A04:2025",
      hint="Load a >=256-bit random secret from env/secret manager; rotate (invalidates existing tokens)."),
    R("tls-verify-off", "TLS certificate/hostname verification disabled",
      r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED[\"']?\]?\s*=\s*[\"']?0|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFY(PEER|HOST)\s*,\s*(0|false)|ssl\._create_unverified_context|check_hostname\s*=\s*False|CERT_NONE|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|(?i:trustall)|badCertificateCallback\s*=.*=>\s*true|URLCredential\(\s*trust:|SecTrustSetExceptions|disableCertificateVerification|(?<![\w.])verify\s*=\s*False",
      exts=CODE, sev="high", conf="medium", cwe="CWE-295", std="A04:2025",
      hint="Remove the bypass; for self-signed internal services, pin the specific CA instead."),
    R("android-ssl-proceed", "WebView ignores TLS errors (handler.proceed())", r"\bhandler\??\.proceed\(\s*\)",
      exts=JVM, sev="high", conf="high", cwe="CWE-295", std="MASVS-NETWORK"),
    R("android-trust-all", "Custom TrustManager/HostnameVerifier that accepts everything",
      r"checkServerTrusted\([^)]*\)\s*(\{\s*\}|=\s*Unit|\{\s*//)|verify\([^)]*\)\s*(:\s*Boolean\s*)?(=\s*true|\{\s*return\s+true)|HostnameVerifier\s*\{\s*\w+\s*,\s*\w+\s*->\s*true\s*\}",
      exts=JVM, sev="high", conf="medium", cwe="CWE-295", std="MASVS-NETWORK"),
    R("cookie-flags-off", "Session cookie without HttpOnly/Secure/SameSite",
      r"httpOnly\s*:\s*false|(SESSION|CSRF)_COOKIE_(SECURE|HTTPONLY)\s*=\s*False|sameSite\s*:\s*[\"']?none|setHttpOnly\(\s*false\)|setSecure\(\s*false\)|(?<![\w.])secure\s*:\s*false|httponly\s*=\s*False",
      exts=SERVER, sev="medium", conf="low", cwe="CWE-1004", std="A07:2025", kind="hardening"),
    R("cors-permissive", "Permissive CORS (wildcard or reflected origin)",
      r"(?i)Access-Control-Allow-Origin[\"']?\s*[,:]\s*[\"']\*|origin\s*:\s*([\"']\*[\"']|true\b)|CORS_(ORIGIN_)?ALLOW_ALL(_ORIGINS)?\s*=\s*True|AllowAnyOrigin\(\)|allow_origins\s*=\s*\[\s*[\"']\*|@CrossOrigin\(\s*(origins\s*=\s*)?\"\*\"|setHeader\(\s*[\"']Access-Control-Allow-Origin[\"']\s*,\s*req\.headers\.origin",
      exts=SERVER, sev="medium", conf="medium", cwe="CWE-942", std="A02:2025",
      hint="High if combined with credentials:true (any site can read authenticated responses)."),
    R("debug-enabled", "Debug mode / debugger enabled",
      r"app\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True|FLASK_DEBUG\s*=\s*1|app\.debug\s*=\s*True|UseDeveloperExceptionPage|display_errors\s*=\s*(On|1)|consider_all_requests_local\s*=\s*true",
      exts=SERVER | {".env", ".ini", ".cfg", ".toml"}, sev="high", conf="medium", cwe="CWE-489", std="A02:2025",
      hint="Werkzeug/Django debug in production = info leak, Werkzeug console = RCE."),
    R("error-stack-leak", "Stack trace / internal error returned to client",
      r"res\.[\w().]*?\(\s*[^)]*\b(err|error|e|ex)\.stack|\bstack\s*:\s*(err|error|e|ex)\.stack|traceback\.format_exc\(\)|res\.\w+\([^)]*\b(err|error)\s*\)|printStackTrace\(\)",
      exts=SERVER, sev="medium", conf="low", cwe="CWE-209", std="A10:2025"),
    R("csrf-disabled", "CSRF protection disabled/exempted",
      r"csrf_exempt|csrf\(\)\.disable\(\)|csrf\s*\{\s*it\.disable\(\)|\.csrf\([^)]*disable|WTF_CSRF_(ENABLED|CHECK_DEFAULT)[\"']?\]?\s*=\s*False|skip_before_action\s+:verify_authenticity_token|IgnoreAntiforgeryToken|csrf\s*:\s*false",
      exts=SERVER, sev="medium", conf="medium", cwe="CWE-352", std="A01:2025",
      hint="Fine for pure bearer-token APIs; a vulnerability when auth is cookie-based."),
    R("log-sensitive", "Sensitive value written to logs",
      r"(?i)(console\.(log|info|debug|warn|error)|\bprint|println|NSLog|os_log|logger\.\w+|Logger\.\w+|\blog\.\w+|Log\.[vdiwe]|logging\.\w+|debugPrint|fmt\.Print\w*|System\.out\.print\w*|Timber\.\w)\s*\(.*\b(password|passwd|secret|token|authorization|api_?key|card_?number|cvv|ssn|private_?key|session_?id|otp|refresh_?token)\b",
      exts=CODE, sev="medium", conf="low", cwe="CWE-532", std="A09:2025"),
    R("timing-compare", "Secret compared with non-constant-time equality",
      r"(?i)\b(sig|signature|hmac|digest|mac|api_?key|secret|token)\w*\s*(===?|!==?)\s*\w+|(===?|!==?)\s*\w*(sig|signature|hmac|digest|expected)\b",
      exts=SERVER, sev="low", conf="low", cwe="CWE-208", std="A04:2025", kind="review",
      hint="crypto.timingSafeEqual / hmac.compare_digest / MessageDigest.isEqual."),
    R("cleartext-url", "Cleartext http:// endpoint",
      r"[\"'`]http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|10\.|192\.168\.|\[::1\]|schemas\.|www\.w3\.org|ns\.adobe|xml\.apple|www\.apple\.com/DTDs|json-schema\.org|example\.(com|org))[^\"'`\s]+",
      exts=CODE, sev="medium", conf="medium", cwe="CWE-319", std="A04:2025",
      hint="Use https; on mobile this also requires an ATS/NSC exception that should not exist."),
    R("llm-browser-key", "LLM SDK used from the browser with a secret key", r"dangerouslyAllowBrowser\s*:\s*true",
      exts=JS, sev="high", conf="high", cwe="CWE-522", std="LLM02:2025",
      hint="Proxy LLM calls through your backend; never ship provider keys to clients."),

    # ---------------- iOS (MASVS) ----------------
    R("ios-userdefaults-secret", "Secret stored in UserDefaults (plaintext plist, backed up)",
      r"(?i)(UserDefaults[\w.()]*\.set\([^)]*forKey:\s*[\"'][^\"']*" + SENS + r"|@AppStorage\(\s*[\"'][^\"']*" + SENS + r"|NSUserDefaults.*setObject.*" + SENS + r")",
      exts=SWIFT | OBJC, sev="high", conf="high", cwe="CWE-312", std="MASVS-STORAGE",
      hint="Keychain with kSecAttrAccessibleWhenUnlockedThisDeviceOnly (or AfterFirstUnlockThisDeviceOnly for background)."),
    R("ios-keychain-always", "Keychain item accessible while device is locked",
      r"kSecAttrAccessibleAlways(ThisDeviceOnly)?\b|\.always(ThisDeviceOnly)?\b(?=.*accessib)", exts=SWIFT | OBJC,
      sev="medium", conf="high", cwe="CWE-922", std="MASVS-STORAGE"),
    R("ios-no-file-protection", "File written without Data Protection",
      r"\.noFileProtection|NSFileProtectionNone|FileProtectionType\.none|\.protectionKey\s*:\s*FileProtectionType\.none",
      exts=SWIFT | OBJC, sev="medium", conf="high", cwe="CWE-311", std="MASVS-STORAGE"),
    R("ios-pasteboard", "Sensitive data on the general pasteboard", r"UIPasteboard\.general\.(string|strings|items|setValue|setItems)",
      exts=SWIFT | OBJC, sev="low", conf="low", cwe="CWE-200", std="MASVS-PLATFORM", kind="review",
      line_unless=r"localOnly", hint="Use localOnly + expirationDate options, or don't copy secrets."),
    R("ios-webview-file-access", "WKWebView file:// universal access enabled",
      r"allowFileAccessFromFileURLs|allowUniversalAccessFromFileURLs|UIWebView\b", exts=SWIFT | OBJC,
      sev="high", conf="medium", cwe="CWE-749", std="MASVS-PLATFORM", line_unless=r"\(\s*false\b|\bNO\b|=\s*false"),
    R("ios-webview-js-interp", "JavaScript built by string interpolation for evaluateJavaScript",
      r"evaluateJavaScript\(\s*\"[^\"]*\\\(", exts=SWIFT, sev="medium", conf="medium", cwe="CWE-94", std="MASVS-PLATFORM",
      hint="Pass data via callAsyncJavaScript(arguments:) or JSON-encode it."),
    R("ios-js-bridge", "WKWebView JavaScript bridge (message handler)",
      r"add\(\s*\w+\s*,\s*name:|addScriptMessageHandler|func\s+userContentController\(", exts=SWIFT | OBJC,
      sev="medium", conf="low", cwe="CWE-749", std="MASVS-PLATFORM", kind="entrypoint",
      hint="Check message.frameInfo.securityOrigin and the page origin before acting; never return secrets."),
    R("ios-biometric-bool", "Biometric check whose result is only a Bool (bypassable)",
      r"evaluatePolicy\(\s*\.deviceOwnerAuthentication(WithBiometrics)?", exts=SWIFT | OBJC,
      sev="medium", conf="low", cwe="CWE-287", std="MASVS-AUTH",
      skip_if=r"SecAccessControlCreateWithFlags|biometryCurrentSet|\.userPresence",
      hint="Bind to a Keychain item with SecAccessControl(.biometryCurrentSet) so the secret is released only by the Secure Enclave."),
    R("ios-deeplink-handler", "Deep link / universal link handler (entry point)",
      r"func\s+application\([^)]*open\s+url|\.onOpenURL\s*\{|openURLContexts|continue\s+userActivity|func\s+scene\([^)]*willConnectTo",
      exts=SWIFT, sev="info", conf="high", cwe="CWE-939", std="MASVS-PLATFORM", kind="entrypoint",
      hint="Validate host/path/params; require user confirmation for state-changing actions."),

    # ---------------- Android (MASVS) ----------------
    R("android-world-mode", "World-readable/writable file mode", r"MODE_WORLD_(READABLE|WRITEABLE)", exts=JVM,
      sev="high", conf="high", cwe="CWE-276", std="MASVS-STORAGE"),
    R("android-prefs-secret", "Secret stored in plain SharedPreferences",
      r"(?i)\.put(String|StringSet)\(\s*[\"'][^\"']*" + SENS, exts=JVM, sev="medium", conf="medium",
      cwe="CWE-312", std="MASVS-STORAGE", skip_if=r"EncryptedSharedPreferences|EncryptedFile|Tink",
      hint="Keystore-backed encryption (Tink / EncryptedSharedPreferences / DataStore+Keystore)."),
    R("android-external-storage", "External/shared storage use", r"getExternalStorage(Directory|PublicDirectory)\(|Environment\.getExternalStorage|getExternalFilesDir\(",
      exts=JVM, sev="low", conf="low", cwe="CWE-922", std="MASVS-STORAGE", kind="review"),
    R("android-webview-bridge", "WebView addJavascriptInterface (JS bridge)", r"addJavascriptInterface\(",
      exts=JVM, sev="high", conf="medium", cwe="CWE-749", std="MASVS-PLATFORM",
      hint="Any page loaded in the WebView can call @JavascriptInterface methods; restrict loaded origins."),
    R("android-webview-file", "WebView file access from file URLs",
      r"setAllowFileAccess(FromFileURLs)?\(\s*true|setAllowUniversalAccessFromFileURLs\(\s*true|allow(Universal)?(File)?AccessFromFileURLs\s*=\s*true|allowFileAccess\s*=\s*true",
      exts=JVM, sev="high", conf="medium", cwe="CWE-200", std="MASVS-PLATFORM"),
    R("android-webview-intent-url", "WebView loads a URL taken from an Intent",
      r"loadUrl\([^)]*(getStringExtra|getData|intent\.|\.data\b|data\?\.|uri\b|Uri\.parse)",
      exts=JVM, sev="high", conf="medium", cwe="CWE-939", std="MASVS-PLATFORM"),
    R("android-intent-redirect", "Intent redirection (launching an Intent received from outside)",
      r"getParcelableExtra(<Intent>)?\([^)]*\)|startActivity\(\s*intent\.getParcelableExtra", exts=JVM,
      sev="medium", conf="low", cwe="CWE-940", std="MASVS-PLATFORM", kind="review"),
    R("android-pendingintent-mutable", "Mutable PendingIntent", r"PendingIntent\.get(Activity|Service|Broadcast)\([^)]*FLAG_MUTABLE",
      exts=JVM, sev="medium", conf="low", cwe="CWE-927", std="MASVS-PLATFORM"),
    R("android-sql", "SQLite query built by concatenation/template",
      r"(rawQuery|execSQL|query)\(\s*\"[^\"]*(\"\s*\+|\$\{?\w)", exts=JVM, sev="high", conf="medium", cwe="CWE-89",
      std="MASVS-CODE"),

    # ---------------- React Native / Flutter / web storage ----------------
    R("rn-asyncstorage-secret", "Secret stored in AsyncStorage (unencrypted)",
      r"(?i)AsyncStorage\.setItem\(\s*[\"'`][^\"'`]*" + SENS, exts=JS, sev="medium", conf="medium",
      cwe="CWE-312", std="MASVS-STORAGE", hint="react-native-keychain / expo-secure-store."),
    R("flutter-prefs-secret", "Secret stored in SharedPreferences (Flutter)",
      r"(?i)\.set(String|StringList)\(\s*[\"'][^\"']*" + SENS, exts=DART, sev="medium", conf="medium",
      cwe="CWE-312", std="MASVS-STORAGE", hint="flutter_secure_storage."),
    R("rn-webview-origin", "RN WebView allows any origin / file access",
      r"originWhitelist=\{\s*\[\s*[\"']\*|allowFileAccess=\{true\}|allowUniversalAccessFromFileURLs=\{true\}|mixedContentMode=[\"']always",
      exts=JS, sev="medium", conf="medium", cwe="CWE-749", std="MASVS-PLATFORM"),
    R("web-localstorage-token", "Auth token in localStorage (stealable by any XSS)",
      r"(?i)(localStorage|sessionStorage)\.setItem\(\s*[\"'`][^\"'`]*(token|jwt|session|auth)", exts=JS,
      sev="low", conf="medium", cwe="CWE-922", std="A07:2025", kind="hardening",
      hint="Prefer an HttpOnly Secure SameSite cookie for session tokens."),
]

CONFIG_RULES = [
    # Terraform
    R("tf-open-ingress", "Security group open to the internet", r"cidr_blocks\s*=\s*\[[^\]]*\"0\.0\.0\.0/0\"|ipv6_cidr_blocks\s*=\s*\[[^\]]*\"::/0\"",
      exts={".tf"}, sev="medium", conf="low", cwe="CWE-284", std="A02:2025", kind="review",
      hint="High when the port is SSH/RDP/DB; fine for 80/443 on a load balancer."),
    R("tf-public-bucket", "Public bucket ACL / public access block disabled",
      r"acl\s*=\s*\"public-read(-write)?\"|block_public_(acls|policy)\s*=\s*false|restrict_public_buckets\s*=\s*false",
      exts={".tf"}, sev="high", conf="medium", cwe="CWE-284", std="A02:2025"),
    R("tf-public-db", "Publicly accessible database", r"publicly_accessible\s*=\s*true", exts={".tf"},
      sev="high", conf="high", cwe="CWE-284", std="A02:2025"),
    R("tf-unencrypted", "Storage encryption disabled", r"(encrypted|storage_encrypted|enable_encryption)\s*=\s*false",
      exts={".tf"}, sev="medium", conf="high", cwe="CWE-311", std="A04:2025"),
    # Kubernetes / compose
    R("k8s-privileged", "Privileged container / host namespaces",
      r"privileged:\s*true|hostNetwork:\s*true|hostPID:\s*true|hostIPC:\s*true|allowPrivilegeEscalation:\s*true",
      exts=YAML, sev="high", conf="medium", cwe="CWE-250", std="A02:2025", skip_if=r"(?m)^\s*(on|jobs):"),
    R("k8s-root-user", "Container runs as UID 0", r"runAsUser:\s*0\b|runAsNonRoot:\s*false", exts=YAML,
      sev="medium", conf="high", cwe="CWE-250", std="A02:2025", kind="hardening"),
    # Web servers
    R("nginx-autoindex", "Directory listing enabled", r"^\s*autoindex\s+on", exts={".conf"},
      sev="medium", conf="high", cwe="CWE-548", std="A02:2025"),
    R("tls-old-protocol", "Obsolete TLS/SSL protocol enabled", r"ssl_protocols[^;]*(SSLv[23]|TLSv1(\.1)?(?![.\d]))|SSLProtocol[^\n]*(\+SSLv3|\+TLSv1(?![.\d]))",
      exts={".conf"}, sev="medium", conf="high", cwe="CWE-326", std="A04:2025"),
    # Dependency hygiene
    R("dep-unpinned", "Dependency pinned to latest/*", r"\"[@\w/.-]+\"\s*:\s*\"(\*|latest|x)\"",
      names=["package.json"], sev="low", conf="high", cwe="CWE-1357", std="A03:2025", kind="hardening"),
    R("gradle-no-minify", "Release build without R8/ProGuard", r"(minifyEnabled\s+false|isMinifyEnabled\s*=\s*false)",
      names=["build.gradle", "build.gradle.kts"], sev="low", conf="medium", cwe="CWE-656", std="MASVS-RESILIENCE",
      kind="hardening"),
    R("gradle-debuggable", "Debuggable build type", r"(debuggable\s+true|isDebuggable\s*=\s*true)",
      names=["build.gradle", "build.gradle.kts"], sev="medium", conf="low", cwe="CWE-489", std="MASVS-RESILIENCE",
      kind="review", hint="Only a problem in a release buildType."),
    R("gradle-secret-field", "Secret compiled into the app via buildConfigField/resValue",
      r"(?i)(buildConfigField|resValue)\s*\(?\s*[\"']String[\"']\s*,\s*[\"']\w*(secret|key|token|password)\w*[\"']\s*,\s*[\"']\\?\"?[^\"'$]{6,}",
      names=["build.gradle", "build.gradle.kts"], sev="high", conf="medium", cwe="CWE-798", std="MASVS-STORAGE",
      hint="Anything in the APK is public. Keep server secrets on the server; ship only scoped public keys."),
]


# ---------------------------------------------------------------- legal / compliance leads
# kind="legal": a lead for the audit's legal pass (references/legal.md), never a security vulnerability. `juris`
# lists where the requirement exists; the scanner keeps a lead only for the published markets / shipped stores.
UI = TPL | SWIFT | KT | DART | JS
CONSENT_WORDS = r"(?:marketing|newsletter|promo\w*|advert\w*|ads|sms|push|opt[-_]?in|consent|광고|마케팅)"

LEGAL_RULES = [
    R("legal-prechecked-consent", "Optional/marketing consent checkbox is pre-checked",
      r"<input\b(?=[^>]*\btype\s*=\s*[\"']?checkbox)(?=[^>]*\b(?:name|id)\s*=\s*[\"'][^\"']*" + CONSENT_WORDS + r")"
      r"(?=[^>]*\s(?:checked|defaultChecked)(?:\s*=\s*(?:[\"']?(?:checked|true)[\"']?|\{\s*true\s*\}))?(?=[\s/>]))[^>]*>",
      exts=TPL, sev="medium", conf="high", kind="legal", flags=I, juris=["KR", "EU", "UK"],
      hint="Silence or a pre-ticked box is not consent (GDPR recital 32, CJEU C-673/17); KR PIPA 22(1) separate consent."),
    R("legal-prechecked-consent-state", "Consent/marketing toggle defaults to true",
      r"\b(?:var|val|let|const)\s+\[?\s*\w*(?:marketing|newsletter|promo|optin|opt_in|consent|adsAgree|pushAgree|smsAgree)\w*"
      r"(?:\s*,\s*\w+\s*\])?\s*(?::\s*Bool(?:ean)?\s*)?(?:=\s*(?:useState\(\s*)?|by\s+remember\s*\{\s*mutableStateOf\(\s*)true\b",
      exts=SWIFT | KT | DART | JS, sev="medium", conf="medium", kind="legal", flags=I, juris=["KR", "EU", "UK"],
      hint="Initial state of a consent control must be off; only an affirmative user action may set it."),
    R("legal-bundled-consent", "Terms, privacy and marketing consent bundled in one statement",
      r"(?=.*(?:agree|동의|consent|accept))(?:(?:terms|이용\s?약관|약관).{0,80}(?:privacy|개인정보).{0,120}(?:marketing|newsletter|promotion|광고|마케팅)"
      r"|(?:marketing|광고|마케팅).{0,80}(?:terms|이용\s?약관).{0,80}(?:privacy|개인정보))",
      exts=UI, sev="medium", conf="medium", kind="legal", flags=I, juris=["KR", "EU", "UK"],
      hint="KR PIPA 22(1): each consent item separately (marketing: 22(1)7). GDPR 7(2): clearly distinguishable request."),
    R("legal-rrn-collection", "Korean resident registration number (주민등록번호) collected or stored",
      r"\b(?:rrn|jumin(?:_?no|_?num|_?number)?|resident_?reg(?:istration)?_?(?:no|num|number)?)\b|주민\s?(?:등록)?\s?번호",
      exts=CODE | TPL | {".sql"}, sev="high", conf="medium", kind="legal", flags=I, juris=["KR"],
      line_unless=r"받지\s?않|수집하지\s?않|do not collect|never collect",
      hint="PIPA 24-2(1): processing RRN is prohibited without a specific statutory basis; 24-2(3): sign-up must work without it."),
    R("legal-tracking-no-consent", "Analytics/advertising tag loaded with no consent gate in this file",
      r"gtag\(\s*['\"]config|fbq\(\s*['\"]init|googletagmanager\.com/(?:gtag|gtm)|connect\.facebook\.net/[^'\"]*fbevents|static\.hotjar\.com"
      r"|_hjSettings|clarity\.ms/tag|amplitude\.(?:init|getInstance\(\)\.init)|mixpanel\.init|posthog\.init|analytics\.load\(",
      exts=TPL | JS, sev="medium", conf="medium", kind="legal", flags=I, juris=["EU", "UK", "US-CA", "KR"],
      skip_if=r"(?i)consent|cookiebot|onetrust|didomi|usercentrics|klaro|cookieyes|iubenda|osano|termly|\bcmp\b",
      once_per_file=True,
      hint="EU: ePrivacy 5(3) consent before non-essential cookies. US-CA: 'sharing' for ads needs opt-out (1798.120/135). "
           "KR: disclose in the privacy policy (PIPA 30(1)7)."),
    R("legal-pii-to-analytics", "Direct identifiers sent to an analytics/monitoring SDK",
      r"\b(?:logEvent|setUserProperty|setUserProperties|identify|setUserId|people\.set|setAttribute|setCustomKey|setUser)\s*\(.{0,100}?"
      r"['\"]?\b(?:email|e_?mail|phone(?:_?number)?|phoneNumber|birth_?date|full_?name|rrn|ssn)\b['\"]?\s*[:,]\s*(?!['\"]|true\b|false\b|\d)[A-Za-z_$]",
      exts=CODE, sev="medium", conf="low", kind="legal", flags=I, juris=["KR", "EU", "UK", "GOOGLE-PLAY"],
      once_per_file=True,
      hint="A third party now receives identifiers: disclose the recipient (PIPA 30(1)3-4, GDPR 13(1)) or stop sending them."),
    R("legal-health-data", "Health data handled (special-category / sensitive data)",
      r"\bHKHealthStore\b|\bHealthConnectClient\b|androidx\.health\.connect|\b(?:heart_?rate|blood_?pressure|blood_?glucose|diagnos(?:is|es)|medications?|symptoms?)\b\s*[:=(]",
      exts=SWIFT | KT | JAVA | DART | JS | PY, sev="medium", conf="low", kind="legal", flags=I, juris=["EU", "UK", "KR", "GOOGLE-PLAY"],
      once_per_file=True,
      hint="GDPR 9(2)(a) explicit consent; KR PIPA 23(1)1 consent separate from other consents; Play health permissions policy."),
    R("legal-location-collection", "Precise/background device location collected",
      r"\bCLLocationManager\(|requestWhenInUseAuthorization|requestAlwaysAuthorization|FusedLocationProviderClient|getFusedLocationProviderClient"
      r"|requestLocationUpdates|navigator\.geolocation\.|android\.permission\.ACCESS_(?:FINE|COARSE|BACKGROUND)_LOCATION|Geolocator\.getCurrentPosition",
      exts=SWIFT | OBJC | JVM | JS | DART | {".xml"}, sev="low", conf="low", kind="legal", juris=["KR", "APPLE", "GOOGLE-PLAY"],
      once_per_file=True,
      hint="KR: 위치정보법 15(1)/19(1) consent after stating items in the terms; 9(1) LBS business report. Stores: purpose strings/disclosure."),
    R("legal-auto-renewal", "Auto-renewing subscription sold",
      r"subscriptions\.create|auto_?renew|isAutoRenewable|recurring\s*[:=]\s*\{|interval\s*:\s*['\"](?:month|year)['\"]|정기\s?결제|자동\s?갱신"
      r"|Product\.SubscriptionInfo|SKProductSubscriptionPeriod|ProductType\.SUBS",
      exts=CODE | TPL, sev="low", conf="low", kind="legal", flags=I, juris=["US-CA", "KR"],
      once_per_file=True,
      hint="CA B&P 17602(a): clear terms + affirmative consent; 17602(d): online cancel. KR 전자상거래법 13(6), 21-2(1)4."),
    R("legal-optional-consent-forced", "Service refused when optional/marketing consent is declined",
      r"\bif\s*\(?\s*(?:!\s*|not\s+)[\w.$\[\]'\"()]*?(?:marketing|newsletter|promo|optin|opt_in|ads?_?consent|optional_?consent)\w*['\"\]]?\s*\)*\s*[:{]?\s*"
      r"(?:return\b[^;\n]*(?:4\d\d|error|false|abort)|throw\b|raise\b|abort\(|res\.status\(\s*4\d\d)",
      exts=SERVER | SWIFT | DART, sev="medium", conf="medium", kind="legal", flags=I, juris=["KR", "EU", "UK"],
      # shortcut: check and refusal must be on one line; a refusal on the next line is left to the audit's manual pass
      hint="KR PIPA 22(5) and 16(3): no refusal of service for declining optional/marketing consent. GDPR 7(4): freely given."),
]
