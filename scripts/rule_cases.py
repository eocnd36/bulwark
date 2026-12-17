"""One vulnerable case and one safe look-alike (decoy) per scanner rule.

CASES: (rule_id, vulnerable_files, safe_files). Each *_files is {relative path: content}. A rule must fire on the
vulnerable files and must NOT fire on the safe ones. Credential-shaped strings are assembled from fragments so this
file itself never contains one (GitHub push protection).
"""
import base64
import json


def j(*parts):
    return "".join(parts)


def jwt(claims):
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")  # noqa: E731
    return j(b({"alg": "HS256", "typ": "JWT"}), ".", b(claims), ".", "c2lnbmF0dXJlc2lnbmF0dXJl")


A16 = "QWERTYUIOPASDFGH"
R40 = "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6kL9n"


def plist(body):
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n<dict>\n' + body + "\n</dict>\n</plist>\n")


def manifest(app_attrs="", components=""):
    return ('<?xml version="1.0" encoding="utf-8"?>\n<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
            "  <application " + app_attrs + ">\n" + components + "\n  </application>\n</manifest>\n")


SAFE_APP = 'android:allowBackup="false"'
NSC = "app/src/main/res/xml/network_security_config.xml"
WF = ".github/workflows/ci.yml"
SAFE_WF = ("on: push\npermissions:\n  contents: read\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
           "      - uses: actions/checkout@v4\n      - uses: someorg/tool@" + "0123456789abcdef0123456789abcdef01234567" + "\n"
           "      - run: npm test\n")
SAFE_DOCKER = "FROM node:20.18-slim\nWORKDIR /app\nCOPY . .\nUSER node\nCMD [\"node\", \"server.js\"]\n"
SB = "supabase/migrations/001.sql"

CASES = [
    # ---------------- secrets ----------------
    ("secret-aws-access-key", {"c.py": "aws_id = '" + j("AK", "IA", A16) + "'\n"},
     {"c.py": "aws_id = '" + j("AK", "IA", "IOSFODNN7EXAMPLE") + "'  # AWS documentation key\n"}),
    ("secret-aws-secret-key", {"c.py": 'aws_secret_access_key = "' + R40 + '"\n'},
     {"c.py": 'aws_secret_access_key = os.environ["AWS_SECRET_ACCESS_KEY"]\n'}),
    ("secret-github-token", {"c.js": "const t = '" + j("gh", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8") + "';\n"},
     {"c.js": "const t = '" + j("gh", "p_", "x" * 36) + "';\n"}),
    ("secret-gitlab-token", {"c.js": "const t = '" + j("gl", "pat-", "Ab3De6Gh9Jk2Mn5Pq8St") + "';\n"},
     {"c.js": "const t = '" + j("gl", "pat-", "x" * 20) + "';\n"}),
    ("secret-slack", {"c.js": "const t = '" + j("xo", "xb-", "1234567890-AbCdEfGhIjKlMn") + "';\n"},
     {"c.js": "const t = '" + j("xo", "xb-", "your-token-here") + "';\n"}),
    ("secret-stripe-live", {"c.js": "const k = '" + j("sk", "_live_", "51AbCdEfGhIjKlMnOpQrStUv") + "';\n"},
     {"c.js": "const k = '" + j("pk", "_live_", "51AbCdEfGhIjKlMnOpQrStUv") + "'; // publishable key is public\n"}),
    ("secret-stripe-test", {"c.js": "const k = '" + j("sk", "_test_", "51AbCdEfGhIjKlMnOpQrStUv") + "';\n"},
     {"c.js": "const k = '" + j("pk", "_test_", "51AbCdEfGhIjKlMnOpQrStUv") + "';\n"}),
    ("secret-anthropic", {"c.py": "k = '" + j("sk-", "ant-", "api03-", "Ab3De6Gh9Jk2Mn5Pq8St1Vw4Yz7") + "'\n"},
     {"c.py": "k = os.environ['ANTHROPIC_API_KEY']\n"}),
    ("secret-openai", {"c.py": "k = '" + j("sk-", "proj-", "Ab3De6Gh9Jk2Mn5Pq8St1Vw4Yz7Bc0Ef3Hj6") + "'\n"},
     {"c.py": "k = 'sk-proj-abc'  # truncated in docs\n"}),
    ("secret-sendgrid", {"c.py": "k = '" + j("SG", ".", "Ab3De6Gh9Jk2Mn5Pq8St1V", ".", "Ab3De6Gh9Jk2Mn5Pq8St1Vw4Yz7Bc0Ef3Hj6Kl9Np2Q") + "'\n"},
     {"c.py": "k = os.getenv('SENDGRID_API_KEY')\n"}),
    ("secret-google-oauth", {"c.py": "s = '" + j("GOC", "SPX-", "Ab3De6Gh9Jk2Mn5Pq8St1Vw4Yz7B") + "'\n"},
     {"c.py": "client_id = '1234-abc.apps.googleusercontent.com'\n"}),
    ("secret-fcm-server-key", {"c.py": "k = '" + j("AAAA", "Ab3De6G", ":", "Ab3De6Gh9J" * 14) + "'\n"},
     {"c.py": "k = 'AAAA'\n"}),
    ("secret-private-key", {"key.pem": j("-----BEGIN ", "RSA PRIVATE KEY-----") + "\nMIIE\n-----END RSA PRIVATE KEY-----\n"},
     {"key.pem": "-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----\n"}),
    ("secret-db-url", {"c.env": "DATABASE_URL=" + j("postgres://", "admin:", "S3cretPass99", "@db.internal/app") + "\n"},
     {"c.env": "DATABASE_URL=postgres://admin:${DB_PASSWORD}@db.internal/app\n"}),
    ("secret-google-api-key", {"c.js": "apiKey: '" + j("AI", "za", "SyAb3De6Gh9Jk2Mn5Pq8St1Vw4Yz7Bc0EfG") + "',\n"},
     {"c.js": "apiKey: '" + j("AI", "za", "x" * 35) + "',\n"}),
    ("secret-generic", {"c.py": 'client_secret = "q8Fz2LmP9xT4vB7n"\n'},
     {"c.py": 'client_secret = os.environ.get("CLIENT_SECRET")\npassword = "changeme"\npassword_hint = "Enter your password"\n'}),
    ("secret-jwt-literal", {"c.js": "const t = '" + jwt({"sub": "42", "role": "authenticated"}) + "';\n"},
     {"c.js": "const t = 'eyJhbGciOi.eyJzdWIiOi.abcdefghijk';\n"}),
    ("secret-supabase-anon", {"c.js": "const k = '" + jwt({"iss": "supabase", "role": "anon"}) + "';\n"},
     {"c.js": "const k = '" + jwt({"iss": "supabase", "role": "authenticated"}) + "';\n"}),
    ("secret-supabase-service-role", {"c.swift": 'let k = "' + jwt({"iss": "supabase", "role": "service_role"}) + '"\n'},
     {"c.swift": 'let k = "' + jwt({"iss": "supabase", "role": "anon"}) + '"\n'}),

    # ---------------- injection ----------------
    ("sql-interpolation", {"q.rb": 'db.execute("SELECT * FROM t WHERE id = " + uid)\n'},
     {"q.py": 'cur.execute("SELECT * FROM t WHERE id = %s", (uid,))\n'}),
    ("sql-py-format", {"q.py": 'cur.execute(f"SELECT * FROM t WHERE id={uid}")\n'},
     {"q.py": 'cur.execute("SELECT * FROM t WHERE id=?", (uid,))\n'}),
    ("sql-js-template", {"q.js": "db.query(`SELECT * FROM t WHERE id=${id}`);\n"},
     {"q.js": "db.query('SELECT * FROM t WHERE id=$1', [id]);\n"}),
    ("sql-jvm-go-concat", {"Q.java": 'stmt.executeQuery("SELECT * FROM t WHERE id=" + id);\n'},
     {"Q.java": 'PreparedStatement ps = conn.prepareStatement("SELECT * FROM t WHERE id=?");\n'}),
    ("nosql-operator", {"u.js": "const u = await User.findOne({ email: req.body.email });\n"},
     {"u.js": "const u = await User.findOne({ email: String(req.body.email) });\n"}),
    ("nosql-where", {"u.js": 'db.users.find({ $where: "this.age > " + age });\n'},
     {"u.js": "db.users.find({ where: { age } });\n"}),
    ("cmd-js-exec", {"c.js": "exec(`ls ${dir}`);\n"}, {"c.js": "execFile('ls', [dir]);\n"}),
    ("cmd-js-shell", {"c.js": "spawn('sh', ['-c', cmd], { shell: true });\n"},
     {"c.js": "spawn('ls', [dir], { shell: false });\n"}),
    ("cmd-py", {"c.py": 'os.system("rm " + f)\n'}, {"c.py": 'subprocess.run(["rm", f], check=True)\n'}),
    ("cmd-go-shell", {"c.go": 'out, _ := exec.Command("sh", "-c", cmd).Output()\n'},
     {"c.go": 'out, _ := exec.Command("ls", dir).Output()\n'}),
    ("cmd-jvm", {"C.java": "Runtime.getRuntime().exec(cmd);\n"}, {"C.java": "long pid = ProcessHandle.current().pid();\n"}),
    ("cmd-php", {"c.php": '<?php system("ping " . $host);\n'}, {"c.php": '<?php system("uptime");\n'}),
    ("cmd-ruby", {"c.rb": "out = `ls #{dir}`\n"}, {"c.rb": 'system("ls", dir)\n'}),
    ("code-eval-js", {"c.js": "eval(req.query.code);\n"}, {"c.js": "const o = JSON.parse(body);\nmodel.eval();\n"}),
    ("code-eval-py", {"c.py": 'eval(request.args["x"])\n'}, {"c.py": "v = ast.literal_eval(s)\n"}),
    ("deser-py", {"c.py": "obj = pickle.loads(data)\n"},
     {"c.py": "obj = yaml.safe_load(data)\ncfg = yaml.load(f, Loader=yaml.SafeLoader)\nj = json.loads(data)\n"}),
    ("deser-other", {"C.java": "ObjectInputStream in = new ObjectInputStream(sock.getInputStream());\n"},
     {"C.java": "ObjectOutputStream out = new ObjectOutputStream(sock.getOutputStream());\n"}),
    ("ssti-py", {"c.py": "return render_template_string(tpl)\n"},
     {"c.py": 'return render_template("x.html", name=name)\nreturn render_template_string("<h1>Hi {{ n }}</h1>", n=name)\n'}),
    ("ssti-js", {"c.js": "ejs.render(req.body.template, data);\n"}, {"c.js": "ejs.render(templateFromDisk, { name: req.body.name });\n"}),
    ("autoescape-off", {"c.py": "env = Environment(loader=l, autoescape=False)\n"},
     {"c.py": "env = Environment(loader=l, autoescape=select_autoescape())\n"}),
    ("xxe-enabled", {"c.py": "p = etree.XMLParser(resolve_entities=True)\n"},
     {"c.py": "p = etree.XMLParser(resolve_entities=False, no_network=True)\n"}),
    ("xxe-default-parser", {"X.java": "DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n"},
     {"X.java": "DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n"
                'f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n'}),
    ("xxe-py-stdlib", {"c.py": "import xml.etree.ElementTree as ET\nroot = ET.fromstring(data)\n"},
     {"c.py": "import defusedxml.ElementTree as ET\nroot = ET.fromstring(data)\n"}),

    # ---------------- access control / request handling ----------------
    ("path-traversal", {"c.js": "fs.readFileSync(path.join(base, req.query.name));\n"},
     {"c.js": "res.sendFile(safeName, { root: UPLOAD_DIR });\n"}),
    ("upload-user-filename", {"c.py": "f.save(os.path.join(UP, f.filename))\n"},
     {"c.py": "name = secure_filename(f.filename)\nf.save(os.path.join(UP, name))\n"}),
    ("ssrf-tainted", {"c.py": 'r = requests.get(request.args["url"])\n'}, {"c.py": 'r = requests.get(API_BASE + "/status")\n'}),
    ("ssrf-var-url", {"c.js": "const r = await fetch(url);\n"}, {"c.js": "const r = await fetch(CONFIG_URL);\n"}),
    ("open-redirect", {"c.js": "res.redirect(req.query.next);\n"}, {"c.js": "res.redirect('/dashboard');\n"}),
    ("client-identity-header", {"c.js": "if (req.headers['x-role'] === 'admin') next();\n"},
     {"c.js": "if (req.user.role === 'admin') next();\n"}),
    ("mass-assignment", {"c.js": "await User.create(req.body);\n"},
     {"c.js": "await User.create({ name: req.body.name });\nawait User.update({ name: req.body.name }, { where: { id } });\n"}),
    ("django-all-fields", {"forms.py": 'fields = "__all__"\n'}, {"forms.py": 'fields = ["title", "body"]\n'}),
    ("proto-pollution", {"c.js": "_.merge(config, req.body);\n"}, {"c.js": "_.merge(config, pick(req.body, ['theme']));\n"}),
    ("client-trusted-price", {"c.js": "const total = req.body.price * qty;\n"}, {"c.js": "const total = product.price * qty;\n"}),

    # ---------------- XSS ----------------
    ("xss-dom-sink", {"c.js": "el.innerHTML = location.hash;\n"},
     {"c.js": "el.innerHTML = '<b>Hi</b>';\nel.textContent = location.hash;\n"}),
    ("xss-framework-raw", {"c.jsx": "<div dangerouslySetInnerHTML={{ __html: html }} />\n"}, {"c.jsx": "<div>{html}</div>\n"}),
    ("xss-template-raw", {"v.ejs": "<p><%- user.bio %></p>\n"}, {"v.ejs": "<p><%= user.bio %></p>\n"}),
    ("xss-reflected", {"c.js": 'res.send("Hello " + req.query.name);\n'}, {"c.js": "res.json({ name: user.name });\n"}),

    # ---------------- auth / crypto ----------------
    ("password-fast-hash", {"c.py": "h = hashlib.sha256(password.encode()).hexdigest()\n"},
     {"c.py": "h = bcrypt.hashpw(password.encode(), bcrypt.gensalt())\n"}),
    ("weak-hash", {"c.py": "etag = hashlib.md5(data).hexdigest()\n"}, {"c.py": "etag = hashlib.sha256(data).hexdigest()\n"}),
    ("weak-cipher", {"C.java": 'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n'},
     {"C.java": 'Cipher c = Cipher.getInstance("AES/GCM/NoPadding");\n'}),
    ("static-iv", {"c.py": 'iv = b"0123456789abcdef"\n'}, {"c.py": "iv = os.urandom(12)\n"}),
    ("insecure-random", {"c.js": "const token = Math.random().toString(36);\n"},
     {"c.js": "const token = crypto.randomBytes(32).toString('hex');\nconst jitter = Math.random() * 100;\n"}),
    ("jwt-alg-none", {"c.py": 'jwt.decode(t, key, algorithms=["none"])\n'}, {"c.py": 'jwt.decode(t, key, algorithms=["HS256"])\n'}),
    ("jwt-no-verify", {"c.py": 'jwt.decode(t, options={"verify_signature": False})\n'},
     {"c.py": 'claims = jwt.decode(token, key, algorithms=["HS256"])  # PyJWT verifies by default\n'}),
    ("jwt-decode-js", {"c.js": "req.user = jwt.decode(token);\n"},
     {"c.js": "req.user = jwt.verify(token, key, { algorithms: ['HS256'] });\n"}),
    ("jwt-literal-secret", {"c.js": "jwt.sign(payload, 'hunter22');\n"}, {"c.js": "jwt.sign(payload, process.env.JWT_SECRET);\n"}),
    ("tls-verify-off", {"c.py": "requests.get(u, verify=False)\n"},
     {"c.py": 'requests.get(u, verify="/etc/ssl/ca.pem")\n', "c.js": "https.request({ rejectUnauthorized: true });\n"}),
    ("android-ssl-proceed", {"W.kt": "handler.proceed()\n"}, {"W.kt": "handler.cancel()\n"}),
    ("android-trust-all", {"T.kt": "override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}\n"
                                   "val v = HostnameVerifier { _, _ -> true }\n"},
     {"T.kt": "override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) { delegate.checkServerTrusted(chain, authType) }\n"
              "val v = HostnameVerifier { host, session -> host == \"api.example.com\" }\n"}),
    ("cookie-flags-off", {"c.js": "res.cookie('sid', v, { httpOnly: false });\n"},
     {"c.js": "res.cookie('sid', v, { httpOnly: true, secure: true, sameSite: 'lax' });\n"}),
    ("cors-permissive", {"c.js": "app.use(cors({ origin: '*' }));\n"},
     {"c.js": "app.use(cors({ origin: ['https://app.example.com'] }));\n"}),
    ("debug-enabled", {"settings.py": "DEBUG = True\n"}, {"settings.py": 'DEBUG = os.environ.get("DEBUG") == "1"\n'}),
    ("error-stack-leak", {"c.js": "res.status(500).send(err.stack);\n"}, {"c.js": "res.status(500).json({ error: 'internal' });\n"}),
    ("csrf-disabled", {"views.py": "@csrf_exempt\ndef pay(request): pass\n"}, {"views.py": "@login_required\ndef pay(request): pass\n"}),
    ("log-sensitive", {"c.js": 'console.log("token", token);\n'}, {"c.js": 'console.log("user logged in", user.id);\n'}),
    ("timing-compare", {"c.js": "if (signature === expected) ok();\n"}, {"c.js": "if (crypto.timingSafeEqual(a, b)) ok();\n"}),
    ("cleartext-url", {"c.js": 'fetch("http://api.myshop.io/v1");\n'},
     {"c.js": 'fetch("http://localhost:3000");\nconst ns = "http://www.w3.org/2000/svg";\n'}),
    ("llm-browser-key", {"c.js": "new OpenAI({ apiKey, dangerouslyAllowBrowser: true });\n"}, {"c.js": "new OpenAI({ apiKey });\n"}),

    # ---------------- iOS ----------------
    ("ios-userdefaults-secret", {"S.swift": 'UserDefaults.standard.set(token, forKey: "authToken")\n'},
     {"S.swift": 'UserDefaults.standard.set(true, forKey: "onboardingDone")\n'}),
    ("ios-keychain-always", {"K.swift": "q[kSecAttrAccessible as String] = kSecAttrAccessibleAlways\n"},
     {"K.swift": "q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly\n"}),
    ("ios-no-file-protection", {"F.swift": "try d.write(to: u, options: .noFileProtection)\n"},
     {"F.swift": "try d.write(to: u, options: .completeFileProtection)\n"}),
    ("ios-pasteboard", {"P.swift": "UIPasteboard.general.string = otp\n"},
     {"P.swift": 'UIPasteboard.general.setItems([["public.utf8-plain-text": otp]], options: [.localOnly: true, .expirationDate: exp])\n'}),
    ("ios-webview-file-access", {"W.swift": 'config.preferences.setValue(true, forKey: "allowFileAccessFromFileURLs")\n'},
     {"W.swift": 'config.preferences.setValue(false, forKey: "allowFileAccessFromFileURLs")\n'}),
    ("ios-webview-js-interp", {"W.swift": 'webView.evaluateJavaScript("show(\'\\(name)\')")\n'},
     {"W.swift": 'webView.callAsyncJavaScript("show(n)", arguments: ["n": name], in: nil, in: .page)\n'}),
    ("ios-js-bridge", {"W.swift": 'config.userContentController.add(self, name: "bridge")\n'},
     {"W.swift": "config.userContentController.removeAllUserScripts()\n"}),
    ("ios-biometric-bool", {"L.swift": "ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: r) { ok, _ in }\n"},
     {"L.swift": "let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil)\n"
                 "ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: r) { ok, _ in }\n"}),
    ("ios-deeplink-handler", {"A.swift": ".onOpenURL { url in handle(url) }\n"},
     {"A.swift": "func application(_ application: UIApplication, didFinishLaunchingWithOptions o: Opts?) -> Bool { true }\n"}),
    ("ios-ats-disabled", {"Info.plist": plist("<key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict>")},
     {"Info.plist": plist("<key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><false/></dict>")}),
    ("ios-ats-webcontent", {"Info.plist": plist("<key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoadsInWebContent</key><true/></dict>")},
     {"Info.plist": plist("<key>CFBundleName</key><string>A</string>")}),
    ("ios-ats-exception", {"Info.plist": plist("<key>NSAppTransportSecurity</key><dict><key>NSExceptionDomains</key><dict>"
                                               "<key>legacy.example.com</key><dict><key>NSExceptionAllowsInsecureHTTPLoads</key><true/></dict></dict></dict>")},
     {"Info.plist": plist("<key>NSAppTransportSecurity</key><dict><key>NSExceptionDomains</key><dict>"
                          "<key>legacy.example.com</key><dict><key>NSExceptionMinimumTLSVersion</key><string>TLSv1.2</string></dict></dict></dict>")}),
    ("ios-url-scheme", {"Info.plist": plist("<key>CFBundleURLTypes</key><array><dict><key>CFBundleURLSchemes</key><array><string>myapp</string></array></dict></array>")},
     {"Info.plist": plist("<key>CFBundleName</key><string>A</string>")}),
    ("ios-file-sharing", {"Info.plist": plist("<key>UIFileSharingEnabled</key><true/>")},
     {"Info.plist": plist("<key>UIFileSharingEnabled</key><false/>")}),

    # ---------------- Android ----------------
    ("android-world-mode", {"S.kt": 'openFileOutput("f", Context.MODE_WORLD_READABLE)\n'}, {"S.kt": 'openFileOutput("f", Context.MODE_PRIVATE)\n'}),
    ("android-prefs-secret", {"S.kt": 'prefs.edit().putString("auth_token", t).apply()\n'},
     {"S.kt": 'val prefs = EncryptedSharedPreferences.create(ctx, "s", key, AES256_SIV, AES256_GCM)\nprefs.edit().putString("auth_token", t).apply()\n',
      "T.kt": 'prefs.edit().putString("theme", "dark").apply()\n'}),
    ("android-external-storage", {"S.kt": "val dir = Environment.getExternalStorageDirectory()\n"}, {"S.kt": "val dir = context.filesDir\n"}),
    ("android-webview-bridge", {"W.kt": 'web.addJavascriptInterface(Bridge(), "B")\n'}, {"W.kt": 'web.removeJavascriptInterface("B")\n'}),
    ("android-webview-file", {"W.kt": "web.settings.allowFileAccess = true\n"}, {"W.kt": "web.settings.allowFileAccess = false\n"}),
    ("android-webview-intent-url", {"W.kt": 'web.loadUrl(intent.getStringExtra("url")!!)\n'}, {"W.kt": 'web.loadUrl("https://help.example.com")\n'}),
    ("android-intent-redirect", {"A.kt": 'startActivity(intent.getParcelableExtra<Intent>("next"))\n'},
     {"A.kt": "startActivity(Intent(this, Home::class.java))\n"}),
    ("android-pendingintent-mutable", {"N.kt": "PendingIntent.getActivity(ctx, 0, i, PendingIntent.FLAG_MUTABLE)\n"},
     {"N.kt": "PendingIntent.getActivity(ctx, 0, i, PendingIntent.FLAG_IMMUTABLE)\n"}),
    ("android-sql", {"D.kt": "db.rawQuery(\"SELECT * FROM t WHERE n='\" + n + \"'\", null)\n"},
     {"D.kt": 'db.rawQuery("SELECT * FROM t WHERE n=?", arrayOf(n))\n'}),
    ("android-debuggable", {"AndroidManifest.xml": manifest('android:debuggable="true" ' + SAFE_APP)},
     {"AndroidManifest.xml": manifest(SAFE_APP)}),
    ("android-allow-backup", {"AndroidManifest.xml": manifest('android:allowBackup="true"')},
     {"AndroidManifest.xml": manifest(SAFE_APP)}),
    ("android-cleartext", {"AndroidManifest.xml": manifest('android:usesCleartextTraffic="true" ' + SAFE_APP)},
     {"AndroidManifest.xml": manifest('android:usesCleartextTraffic="false" ' + SAFE_APP)}),
    ("android-exported-component", {"AndroidManifest.xml": manifest(SAFE_APP, '<service android:name=".Sync" android:exported="true" />')},
     {"AndroidManifest.xml": manifest(SAFE_APP, '<service android:name=".Sync" android:exported="true" android:permission="com.x.SIGNED" />')}),
    ("android-provider-grant", {"AndroidManifest.xml": manifest(SAFE_APP, '<provider android:name=".Files" android:exported="false" android:grantUriPermissions="true" />')},
     {"AndroidManifest.xml": manifest(SAFE_APP, '<provider android:name=".Files" android:exported="false" />')}),
    ("android-applink-unverified", {"AndroidManifest.xml": manifest(SAFE_APP, '<activity android:name=".L" android:exported="true"><intent-filter>'
                                                                    '<action android:name="android.intent.action.VIEW" /><data android:scheme="https" android:host="x.com" /></intent-filter></activity>')},
     {"AndroidManifest.xml": manifest(SAFE_APP, '<activity android:name=".L" android:exported="true"><intent-filter android:autoVerify="true">'
                                                '<action android:name="android.intent.action.VIEW" /><data android:scheme="https" android:host="x.com" /></intent-filter></activity>')}),
    ("android-custom-scheme", {"AndroidManifest.xml": manifest(SAFE_APP, '<activity android:name=".L" android:exported="true"><intent-filter>'
                                                               '<data android:scheme="myapp" /></intent-filter></activity>')},
     {"AndroidManifest.xml": manifest(SAFE_APP, '<activity android:name=".L" android:exported="true"><intent-filter android:autoVerify="true">'
                                                '<data android:scheme="https" android:host="x.com" /></intent-filter></activity>')}),
    ("android-nsc-cleartext", {NSC: '<network-security-config><base-config cleartextTrafficPermitted="true" /></network-security-config>'},
     {NSC: '<network-security-config><base-config cleartextTrafficPermitted="false" /></network-security-config>'}),
    ("android-nsc-user-ca", {NSC: '<network-security-config><base-config><trust-anchors><certificates src="user" /></trust-anchors></base-config></network-security-config>'},
     {NSC: '<network-security-config><base-config><trust-anchors><certificates src="system" /></trust-anchors></base-config>'
           '<debug-overrides><trust-anchors><certificates src="user" /></trust-anchors></debug-overrides></network-security-config>'}),
    ("android-nsc-override-pins", {NSC: '<network-security-config><base-config><trust-anchors><certificates src="system" overridePins="true" />'
                                        '</trust-anchors></base-config></network-security-config>'},
     {NSC: '<network-security-config><base-config><trust-anchors><certificates src="system" /></trust-anchors></base-config></network-security-config>'}),

    # ---------------- cross-platform mobile / web storage ----------------
    ("rn-asyncstorage-secret", {"s.js": "AsyncStorage.setItem('authToken', t);\n"}, {"s.js": "AsyncStorage.setItem('theme', 'dark');\n"}),
    ("flutter-prefs-secret", {"s.dart": "prefs.setString('session_token', t);\n"}, {"s.dart": "prefs.setString('locale', 'ko');\n"}),
    ("rn-webview-origin", {"w.jsx": "<WebView originWhitelist={['*']} source={{ uri }} />\n"},
     {"w.jsx": "<WebView originWhitelist={['https://*.example.com']} source={{ uri }} />\n"}),
    ("web-localstorage-token", {"s.js": "localStorage.setItem('jwt', t);\n"}, {"s.js": "localStorage.setItem('theme', 'dark');\n"}),

    # ---------------- BaaS ----------------
    ("firebase-open-rules", {"firestore.rules": "match /a/{x} {\n  allow read, write: if true;\n}\n"},
     {"firestore.rules": "match /a/{x} {\n  allow read, write: if request.auth.uid == x;\n}\n"}),
    ("firebase-test-mode", {"firestore.rules": "match /{d=**} {\n  allow read, write: if request.time < timestamp.date(2030, 1, 1);\n}\n"},
     {"firestore.rules": "match /{d=**} {\n  allow read, write: if false;\n}\n"}),
    ("firebase-any-user", {"firestore.rules": "match /posts/{p} {\n  allow read, write: if request.auth != null;\n}\n"},
     {"firestore.rules": "match /posts/{p} {\n  allow write: if request.auth != null && request.auth.uid == resource.data.ownerId;\n"
                         "  allow read: if request.auth != null\n    && resource.data.ownerId == request.auth.uid;\n}\n"}),
    ("supabase-no-rls", {SB: "create table public.notes (id int, user_id uuid);\n"},
     {SB: "create table public.notes (id int, user_id uuid);\nalter table public.notes enable row level security;\n"}),
    ("supabase-open-policy", {SB: 'create policy "all" on public.notes for select using (true);\n'},
     {SB: 'create policy "own" on public.notes for select using (auth.uid() = user_id);\n'}),

    # ---------------- infra / CI / supply chain ----------------
    ("docker-root", {"Dockerfile": "FROM node:20.18-slim\nCMD [\"node\", \"s.js\"]\n"}, {"Dockerfile": SAFE_DOCKER}),
    ("docker-secret-env", {"Dockerfile": "FROM node:20.18-slim\nENV API_TOKEN=abcd1234efgh\nUSER node\n"},
     {"Dockerfile": "FROM node:20.18-slim\nARG NPM_TOKEN\nENV API_TOKEN=${API_TOKEN}\nUSER node\n"}),
    ("docker-unpinned-base", {"Dockerfile": "FROM node:latest\nUSER node\n"}, {"Dockerfile": SAFE_DOCKER}),
    ("docker-curl-pipe-sh", {"Dockerfile": "FROM debian:12\nRUN curl -fsSL https://get.example.sh | sh\nUSER app\n"},
     {"Dockerfile": "FROM debian:12\nRUN curl -fsSLo i.sh https://get.example.sh && sha256sum -c i.sha && sh i.sh\nUSER app\n"}),
    ("gha-pwn-request", {WF: "on: pull_request_target\npermissions:\n  contents: read\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                             "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"},
     {WF: "on: pull_request\npermissions:\n  contents: read\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
          "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"}),
    ("gha-script-injection", {WF: SAFE_WF + '      - run: echo "${{ github.event.issue.title }}"\n'},
     {WF: SAFE_WF + '      - env:\n          T: ${{ github.event.issue.title }}\n        run: echo "$T"\n'}),
    ("gha-write-all", {WF: SAFE_WF.replace("permissions:\n  contents: read", "permissions: write-all")}, {WF: SAFE_WF}),
    ("gha-unpinned-action", {WF: SAFE_WF + "      - uses: someorg/deploy@main\n"}, {WF: SAFE_WF}),
    ("gha-no-permissions", {WF: SAFE_WF.replace("permissions:\n  contents: read\n", "")}, {WF: SAFE_WF}),
    ("env-file-present", {".env": "PORT=3000\n"}, {".env.example": "PORT=3000\nSECRET=\n"}),
    ("dep-unpinned", {"package.json": '{"dependencies": {"lodash": "latest"}}\n'}, {"package.json": '{"dependencies": {"lodash": "^4.17.21"}}\n'}),
    ("gradle-no-minify", {"build.gradle": "release {\n    minifyEnabled false\n}\n"}, {"build.gradle": "release {\n    minifyEnabled true\n}\n"}),
    ("gradle-debuggable", {"build.gradle": "release {\n    debuggable true\n}\n"}, {"build.gradle": "release {\n    debuggable false\n}\n"}),
    ("gradle-secret-field", {"build.gradle": 'buildConfigField "String", "API_SECRET", "\\"abcd1234efgh\\""\n'},
     {"build.gradle": 'buildConfigField "String", "API_BASE_URL", "\\"https://api.example.com\\""\n'}),
    ("tf-open-ingress", {"m.tf": 'cidr_blocks = ["0.0.0.0/0"]\n'}, {"m.tf": 'cidr_blocks = ["10.0.0.0/16"]\n'}),
    ("tf-public-bucket", {"m.tf": 'acl = "public-read"\n'}, {"m.tf": 'acl = "private"\n'}),
    ("tf-public-db", {"m.tf": "publicly_accessible = true\n"}, {"m.tf": "publicly_accessible = false\n"}),
    ("tf-unencrypted", {"m.tf": "storage_encrypted = false\n"}, {"m.tf": "storage_encrypted = true\n"}),
    ("k8s-privileged", {"pod.yaml": "spec:\n  containers:\n    - securityContext:\n        privileged: true\n"},
     {"pod.yaml": "spec:\n  containers:\n    - securityContext:\n        privileged: false\n"}),
    ("k8s-root-user", {"pod.yaml": "securityContext:\n  runAsUser: 0\n"}, {"pod.yaml": "securityContext:\n  runAsUser: 1000\n  runAsNonRoot: true\n"}),
    ("nginx-autoindex", {"conf.d/default.conf": "location /files {\n    autoindex on;\n}\n"},
     {"conf.d/default.conf": "location /files {\n    autoindex off;\n}\n"}),
    ("tls-old-protocol", {"conf.d/default.conf": "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n"},
     {"conf.d/default.conf": "ssl_protocols TLSv1.2 TLSv1.3;\n"}),
]

# ---------------- legal / compliance (kind="legal") ----------------
_SIGNUP = '<form action="/register"><input name="email"><input type="password" name="pw">%s<button>Sign up</button></form>\n'
_TERMS = '<label><input type="checkbox" name="terms" required> I agree to the <a href="/terms">Terms</a> and <a href="/privacy">Privacy Policy</a></label>'
_KR_SHOP = '<html lang="ko"><body><a href="/cart">장바구니</a> <span>12,000원</span></body></html>\n'
LEGAL_CASES = [
    ("legal-prechecked-consent", {"views/signup.html": '<input type="checkbox" name="marketing" checked> 마케팅 수신 동의\n'},
     {"views/signup.html": '<input type="checkbox" name="marketing"> 마케팅 수신 동의\n<input type="checkbox" name="remember" checked> Remember me\n'}),
    ("legal-prechecked-consent-state", {"S.swift": "@State private var marketingOptIn = true\n"},
     {"S.swift": "@State private var marketingOptIn = false\n@State private var rememberMe = true\n"}),
    ("legal-bundled-consent",
     {"views/s.html": '<label><input type="checkbox" name="all" required> 이용약관, 개인정보 수집·이용 및 마케팅 정보 수신에 모두 동의합니다</label>\n'},
     {"views/s.html": '<label><input type="checkbox" name="terms" required> 이용약관 동의 (필수)</label>\n'
                      '<label><input type="checkbox" name="privacy" required> 개인정보 수집·이용 동의 (필수)</label>\n'
                      '<label><input type="checkbox" name="marketing"> 마케팅 정보 수신 동의 (선택)</label>\n'}),
    ("legal-rrn-collection", {"views/s.html": '<input name="jumin" placeholder="주민등록번호">\n'},
     {"views/s.html": '<input name="birthdate" type="date">\n<p>주민등록번호는 수집하지 않습니다.</p>\n'}),
    ("legal-tracking-no-consent", {"views/layout.html": "<script>gtag('config', 'G-TEST');</script>\n"},
     {"views/layout.html": "<script>if (cookieConsent.analytics) { gtag('config', 'G-TEST'); }</script>\n"}),
    ("legal-pii-to-analytics", {"a.js": "analytics.identify({ email: user.email });\n"},
     {"a.js": "analytics.logEvent('signup', { method: 'email' });\nanalytics.identify({ userId: user.id });\n"}),
    ("legal-health-data", {"H.kt": "val client = HealthConnectClient.getOrCreate(context)\n"},
     {"H.kt": "val heartRateLimiter = RateLimiter(3)\n"}),
    ("legal-location-collection", {"L.swift": "let manager = CLLocationManager()\nmanager.requestWhenInUseAuthorization()\n"},
     {"L.swift": "// we never call CLLocationManager()\nlet region = Locale.current.region\n"}),
    ("legal-auto-renewal", {"pay.js": "await stripe.subscriptions.create({ customer: id, items });\n"},
     {"pay.js": "await stripe.paymentIntents.create({ amount, currency: 'usd' });\n"}),
    ("legal-optional-consent-forced",
     {"r.js": "if (!req.body.marketing) return res.status(400).json({ error: 'marketing consent required' });\n"},
     {"r.js": "if (!req.body.marketing) { user.newsletter = false; }\n"
              "if (!req.body.terms) return res.status(400).json({ error: 'terms required' });\n"}),
    ("legal-signup-no-consent", {"views/register.html": _SIGNUP % ""}, {"views/register.html": _SIGNUP % _TERMS}),
    ("legal-no-account-deletion", {"routes.js": "router.post('/register', register);\n"},
     {"routes.js": "router.post('/register', register);\nrouter.delete('/me', auth, deleteAccount);\n"}),
    ("legal-no-privacy-policy", {"routes.js": "router.post('/register', register);\n"},
     {"routes.js": "router.post('/register', register);\napp.get('/privacy', (req, res) => res.render('privacy-policy'));\n"}),
    ("legal-kr-ecommerce-identity", {"views/shop.html": _KR_SHOP},
     {"views/shop.html": _KR_SHOP + "<footer>상호: 예시상점 | 대표자: 홍길동 | 사업자등록번호: 000-00-00000 | 통신판매업신고: 제2026-서울-0000호</footer>\n"}),
    ("legal-ios-privacy-manifest", {"App/Store.swift": 'UserDefaults.standard.set(true, forKey: "onboarded")\n'},
     {"App/Store.swift": 'UserDefaults.standard.set(true, forKey: "onboarded")\n',
      "App/PrivacyInfo.xcprivacy": plist("<key>NSPrivacyAccessedAPITypes</key><array/>")}),
    ("legal-ios-purpose-string",
     {"App/Info.plist": plist("<key>CFBundleName</key><string>A</string>"), "App/Cam.swift": "let device = AVCaptureDevice.default(for: .video)\n"},
     {"App/Info.plist": plist("<key>NSCameraUsageDescription</key><string>Scan receipts</string>"),
      "App/Cam.swift": "let device = AVCaptureDevice.default(for: .video)\n"}),
    ("legal-ios-att-missing", {"Ads.swift": "let idfa = ASIdentifierManager.shared().advertisingIdentifier\n"},
     {"Ads.swift": "let idfa = ASIdentifierManager.shared().advertisingIdentifier\n",
      "Consent.swift": "ATTrackingManager.requestTrackingAuthorization { _ in }\n"}),
    ("legal-marketing-email-no-unsubscribe", {"emails/newsletter.html": "<h1>Spring sale</h1><p>20% off</p>\n"},
     {"emails/newsletter.html": '<h1>Spring sale</h1><p><a href="{{unsubscribe_url}}">Unsubscribe</a></p>\n'}),
    ("legal-no-age-gate", {"views/register.html": _SIGNUP % ('<input type="date" name="birthdate">' + _TERMS)},
     {"views/register.html": _SIGNUP % ('<input type="date" name="birthdate">' + _TERMS) +
                             "<p>Users under 16 need parental consent.</p>\n"}),
    ("legal-kr-overseas-transfer",
     {"views/home.html": '<html lang="ko"><p>안녕하세요</p><p>9,900원</p></html>\n', "firebase.js": "import { initializeApp } from 'firebase/app';\n"},
     {"views/home.html": '<html lang="ko"><p>안녕하세요</p><p>9,900원</p></html>\n', "firebase.js": "import { initializeApp } from 'firebase/app';\n",
      "views/privacy.html": "<p>개인정보 국외 이전: Google LLC (미국)</p>\n"}),
]
CASES += LEGAL_CASES

# ---------------------------------------------------------------- structured configuration (values, units, controls)
def J(obj):
    return json.dumps(obj, indent=2) + "\n"


_HDR = "server {\n  add_header %s;\n}\n"
CONFIG_CASES = [
    ("config-password-min-length", {"config/auth.json": J({"password": {"minLength": 6}})},
     {"config/auth.json": J({"password": {"minLength": 12}})}),
    ("config-access-token-lifetime", {"config/auth.yaml": "jwt:\n  access_token_ttl: 24h\n"},
     {"config/auth.yaml": "jwt:\n  access_token_ttl: 15m\n"}),
    ("config-refresh-token-lifetime", {"config/auth.json": J({"refreshToken": {"ttl": "365d"}})},
     {"config/auth.json": J({"refreshToken": {"ttl": "30d"}})}),
    ("config-session-lifetime", {"config/session.yaml": "session:\n  max_age: 400d\n"},
     {"config/session.yaml": "session:\n  max_age: 7d\n"}),
    ("config-reset-token-lifetime", {"config/auth.json": J({"passwordReset": {"tokenTtlHours": 24}})},
     {"config/auth.json": J({"passwordReset": {"tokenTtlMinutes": 30}})}),
    ("config-refresh-rotation-off", {"config/auth.json": J({"refreshToken": {"rotation": False}})},
     {"config/auth.json": J({"refreshToken": {"rotation": True}})}),
    ("config-no-revoke-on-password-change", {"config/auth.json": J({"passwordChange": {"revokeSessions": False}})},
     {"config/auth.json": J({"passwordChange": {"revokeSessions": True}})}),
    ("config-reset-token-reusable", {"config/auth.json": J({"passwordReset": {"reusable": True}})},
     {"config/auth.json": J({"passwordReset": {"reusable": False}})}),
    ("config-privileged-mfa-off", {"config/auth.json": J({"admin": {"mfaRequired": False}})},
     {"config/auth.json": J({"admin": {"mfaRequired": True}})}),
    ("config-hsts-off", {"config/security.json": J({"security": {"hsts": {"enabled": False}}})},
     {"config/security.json": J({"security": {"hsts": {"enabled": True}}})}),
    ("config-backup-unencrypted", {"infra/storage.json": J({"backups": {"encryption": False}})},
     {"infra/storage.json": J({"backups": {"encryption": True}})}),
    ("config-release-signature-off", {"ci/pipeline.yaml": "release:\n  verify_signature: false\n"},
     {"ci/pipeline.yaml": "release:\n  verify_signature: true\n"}),
    ("config-release-gate-off", {"ci/pipeline.yaml": "security_scan:\n  allow_high: true\n"},
     {"ci/pipeline.yaml": "security_scan:\n  allow_high: false\n"}),
    ("config-production-debug", {"config/production.json": J({"app": {"debug": True}})},
     {"config/development.json": J({"app": {"debug": True}})}),
    ("config-public-sensitive-storage", {"config/storage.json": J({"buckets": {"customer-exports": {"publicRead": True}}})},
     {"config/storage.json": J({"buckets": {"product-images": {"publicRead": True}}})}),
    ("config-public-storage-review", {"config/storage.json": J({"buckets": {"bucket-a": {"publicRead": True}}})},
     {"config/storage.json": J({"buckets": {"bucket-a": {"publicRead": False}}})}),
    ("config-obsolete-tls", {"infra/release.yaml": "tls:\n  min_version: TLSv1.0\n"},
     {"infra/release.yaml": "tls:\n  min_version: TLSv1.2\n"}),
    ("config-weak-csp", {"infra/headers.conf": _HDR % "Content-Security-Policy \"default-src * 'unsafe-inline'\""},
     {"infra/headers.conf": _HDR % "Content-Security-Policy \"default-src 'self'\""}),
    ("config-framing-allowed", {"infra/headers.conf": _HDR % "X-Frame-Options \"ALLOWALL\""},
     {"infra/headers.conf": _HDR % "X-Frame-Options \"DENY\""}),
    ("config-cors-credentials-any-origin",
     {"infra/headers.conf": "server {\n  add_header Access-Control-Allow-Origin $http_origin;\n  add_header Access-Control-Allow-Credentials true;\n}\n"},
     {"infra/headers.conf": "server {\n  add_header Access-Control-Allow-Origin https://app.example.com;\n  add_header Access-Control-Allow-Credentials true;\n}\n"}),
    ("config-personal-response-public-cache",
     {"infra/routes.json": J({"routes": {"/api/account": {"headers": {"Cache-Control": "public, max-age=600"}}}})},
     {"infra/routes.json": J({"routes": {"/static": {"headers": {"Cache-Control": "public, max-age=600"}}}})}),
    ("config-console-no-auth-exposed", {"infra/services.json": J({"services": {"support-dashboard": {"auth": "none", "public": True}}})},
     {"infra/services.json": J({"services": {"support-dashboard": {"auth": "oidc", "public": True}}})}),
    ("config-console-no-auth", {"infra/services.json": J({"services": {"support-dashboard": {"auth": "none"}}})},
     {"infra/services.json": J({"services": {"support-dashboard": {"auth": "oidc"}}})}),
    ("config-expiry-zero", {"config/exports.json": J({"exports": {"linkExpirySeconds": 0}})},
     {"config/exports.json": J({"exports": {"linkExpirySeconds": 900}})}),
    ("config-cookie-not-secure", {"config/session.json": J({"session": {"cookie": {"secure": False, "httpOnly": True}}})},
     {"config/session.json": J({"session": {"cookie": {"secure": True, "httpOnly": True}}})}),
    ("config-cookie-not-httponly", {"config/session.json": J({"session": {"cookie": {"secure": True, "httpOnly": False}}})},
     {"config/session.json": J({"session": {"cookie": {"secure": True, "httpOnly": True}}})}),
    ("config-cookie-samesite-none-insecure", {"config/session.json": J({"session": {"cookie": {"sameSite": "None", "secure": False}}})},
     {"config/session.json": J({"session": {"cookie": {"sameSite": "None", "secure": True}}})}),
    # cross-artifact and licenses
    ("legal-notice-field-gap",
     {"legal/privacy.md": "We collect your email address and name.\n", "views/signup.html": '<input name="email"><input name="phone">\n'},
     {"legal/privacy.md": "We collect your email address, name and phone number.\n", "views/signup.html": '<input name="email"><input name="phone">\n'}),
    ("license-notice-missing", {"third-party-licenses.csv": "name,license,notice\nleft-pad,MIT,no\n"},
     {"third-party-licenses.csv": "name,license,notice\nleft-pad,MIT,yes\n"}),
    ("license-copyleft-review", {"third-party-licenses.csv": "name,license,notice\nreadline,GPL-3.0,yes\n"},
     {"third-party-licenses.csv": "name,license,notice\nleft-pad,MIT,yes\n"}),
]
CASES += CONFIG_CASES

