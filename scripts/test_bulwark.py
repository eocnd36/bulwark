"""Regression tests for the bulwark scanner and renderer: python3 scripts/test_bulwark.py"""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True  # never write __pycache__ into the installed plugin folder
sys.path.insert(0, HERE)
import bulwark  # noqa: E402

sys.path.insert(0, os.path.join(HERE, "..", "tests"))
import materialize  # noqa: E402

_TMP = tempfile.TemporaryDirectory()
materialize.materialize(_TMP.name)  # samples with their fake credentials filled in
SAMPLES = _TMP.name


def hits(sample):
    res = bulwark.scan(os.path.join(SAMPLES, sample))
    return res, {(c["rule"], c["file"]) for c in res["candidates"]}


class SampleDetection(unittest.TestCase):
    def assertHas(self, found, rule, file):
        self.assertIn((rule, file), found, "expected %s in %s" % (rule, file))

    def test_node(self):
        res, f = hits("web-node-shop")
        for rule, file in [
            ("sql-js-template", "routes/api.js"), ("sql-js-template", "routes/auth.js"),
            ("client-identity-header", "routes/admin.js"), ("jwt-decode-js", "lib/auth.js"),
            ("jwt-literal-secret", "config.js"), ("xss-template-raw", "views/product.ejs"),
            ("xss-dom-sink", "public/app.js"), ("ssrf-tainted", "routes/api.js"), ("cmd-js-exec", "routes/api.js"),
            ("path-traversal", "routes/api.js"), ("proto-pollution", "routes/api.js"), ("password-fast-hash", "db.js"),
            ("open-redirect", "routes/auth.js"), ("cookie-flags-off", "routes/auth.js"), ("cors-permissive", "server.js"),
            ("error-stack-leak", "server.js"), ("secret-stripe-live", ".env"), ("secret-aws-access-key", "config.js"),
            ("docker-secret-env", "Dockerfile"), ("gha-pwn-request", ".github/workflows/pr.yml"),
            ("gha-script-injection", ".github/workflows/pr.yml"), ("dep-unpinned", "package.json"),
        ]:
            self.assertHas(f, rule, file)
        # decoys: parameterized queries, Firebase web key must not be a high secret
        bad = [c for c in res["candidates"] if c["file"] == "db.js" and c["rule"].startswith("sql")]
        self.assertEqual(bad, [])
        gkey = [c for c in res["candidates"] if c["file"] == "config.js" and c["line"] == 10]
        self.assertTrue(gkey and all(c["severity"] == "info" for c in gkey), gkey)

    def test_python(self):
        _, f = hits("web-python-notes")
        for rule in ["ssti-py", "jwt-no-verify", "sql-py-format", "deser-py", "xxe-enabled", "upload-user-filename",
                     "cmd-py", "tls-verify-off", "insecure-random", "open-redirect", "debug-enabled", "csrf-disabled",
                     "jwt-literal-secret", "timing-compare"]:
            self.assertHas(f, rule, "app.py")
        self.assertHas(f, "xss-template-raw", "templates/note.html")

    def test_ios(self):
        res, f = hits("ios-wallet")
        for rule, file in [
            ("secret-supabase-service-role", "Wallet/Config.swift"), ("secret-openai", "Wallet/Config.swift"),
            ("supabase-no-rls", "supabase/migrations/20240101_init.sql"), ("tls-verify-off", "Wallet/APIClient.swift"),
            ("ios-userdefaults-secret", "Wallet/SessionStore.swift"), ("ios-keychain-always", "Wallet/SessionStore.swift"),
            ("ios-ats-disabled", "Wallet/Info.plist"), ("ios-biometric-bool", "Wallet/LockScreen.swift"),
            ("ios-no-file-protection", "Wallet/ReceiptCache.swift"), ("ios-js-bridge", "Wallet/WebScreen.swift"),
            ("ios-url-scheme", "Wallet/Info.plist"), ("cleartext-url", "Wallet/Config.swift"),
        ]:
            self.assertHas(f, rule, file)
        rls = [c for c in res["candidates"] if c["rule"] == "supabase-no-rls"]
        self.assertEqual([c["snippet"] for c in rls], ["create table ledger"])  # profiles has RLS

    def test_android(self):
        res, f = hits("android-health")
        m = "app/src/main/"
        k = m + "java/com/example/health/"
        for rule, file in [
            ("firebase-open-rules", "firestore.rules"), ("android-debuggable", m + "AndroidManifest.xml"),
            ("android-exported-component", m + "AndroidManifest.xml"), ("android-cleartext", m + "AndroidManifest.xml"),
            ("android-nsc-user-ca", m + "res/xml/network_security_config.xml"), ("android-ssl-proceed", k + "HelpActivity.kt"),
            ("android-webview-bridge", k + "HelpActivity.kt"), ("android-sql", k + "RecordsProvider.kt"),
            ("android-prefs-secret", k + "TokenStore.kt"), ("android-world-mode", k + "TokenStore.kt"),
            ("gradle-secret-field", "app/build.gradle"), ("android-trust-all", k + "ApiClient.kt"),
        ]:
            self.assertHas(f, rule, file)
        exported = {c["snippet"].split()[1] for c in res["candidates"] if c["rule"] == "android-exported-component"}
        self.assertNotIn(".MainActivity", exported)  # launcher activity is expected to be exported
        fb = [c for c in res["candidates"] if c["rule"].startswith("firebase")]
        self.assertEqual(len(fb), 1)  # the owner-checked users rule is fine

    def test_secrets_are_redacted(self):
        for s in os.listdir(SAMPLES):
            blob = json.dumps(bulwark.scan(os.path.join(SAMPLES, s)))
            for raw in list(materialize.FAKE.values()) + ["secret123", "dev-notebox-key-2023", "hx_live_9f8e7d6c5b4a3f2e1d0c"]:
                self.assertNotIn(raw, blob, "%s leaked raw secret in %s" % (s, raw[:6]))


class FalsePositiveGuards(unittest.TestCase):
    def scan_files(self, files):
        with tempfile.TemporaryDirectory() as d:
            for name, body in files.items():
                os.makedirs(os.path.dirname(os.path.join(d, name)), exist_ok=True)
                with open(os.path.join(d, name), "w") as fh:
                    fh.write(body)
            return {(c["rule"], c["line"]) for c in bulwark.scan(d)["candidates"]}

    def test_bound_params_are_not_sql_injection(self):
        f = self.scan_files({"a.js": "db.all('SELECT id FROM p WHERE name LIKE ?', [`%${q}%`], cb);\n"
                                     "db.all(`SELECT id FROM p WHERE name LIKE '%${q}%'`, cb);\n"})
        self.assertNotIn(("sql-interpolation", 1), f)
        self.assertIn(("sql-interpolation", 2), f)

    def test_gha_env_mapping_is_safe_run_block_is_not(self):
        wf = ("on: pull_request\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
              "      - env:\n          T: ${{ github.event.pull_request.title }}\n        run: echo \"$T\"\n"
              "      - run: |\n          echo start\n          echo \"${{ github.event.issue.body }}\"\n"
              "      - uses: actions/github-script@v7\n        with:\n          script: console.log('${{ github.head_ref }}')\n")
        f = {line for rule, line in self.scan_files({".github/workflows/w.yml": wf}) if rule == "gha-script-injection"}
        self.assertEqual(f, {13, 16})


    def test_firestore_unconditional_and_multiline(self):
        rules = ("service cloud.firestore {\n  match /a/{x} {\n    allow read, write;\n  }\n"
                 "  match /b/{x} {\n    allow read:\n      if true;\n  }\n"
                 "  match /c/{x} {\n    allow read: if request.auth.uid == x;\n  }\n}\n")
        f = {line for rule, line in self.scan_files({"firestore.rules": rules}) if rule == "firebase-open-rules"}
        self.assertEqual(f, {3, 6})

    def test_changes_mode_sees_rls_in_unchanged_migration(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "supabase"))
            open(os.path.join(d, "supabase", "001.sql"), "w").write("create table public.t (id int);\n")
            open(os.path.join(d, "supabase", "002.sql"), "w").write("alter table public.t enable row level security;\n")
            res = bulwark.scan(d, only=["supabase/001.sql"])
            self.assertFalse([c for c in res["candidates"] if c["rule"] == "supabase-no-rls"])
            os.remove(os.path.join(d, "supabase", "002.sql"))
            res = bulwark.scan(d, only=["supabase/001.sql"])
            self.assertTrue([c for c in res["candidates"] if c["rule"] == "supabase-no-rls"])


def rule_cases_plist(body):
    import rule_cases
    return rule_cases.plist(body)


def all_rule_ids():
    import re as _re
    import rules as _r
    src = "".join(open(os.path.join(HERE, f), encoding="utf-8").read() for f in ("bulwark.py", "structured.py"))
    return ({r["id"] for r in _r.SECRET_RULES + _r.CODE_RULES + _r.CONFIG_RULES + _r.LEGAL_RULES}
            | set(_re.findall(r'mk\("([a-z0-9-]+)"', src)))


ALL_MARKETS = ["EU", "KR", "UK", "US"]  # rule tests check the rule itself, not market scoping


def scan_tree(files, only=None, market=None):
    with tempfile.TemporaryDirectory() as d:
        for name, body in files.items():
            full = os.path.join(d, name)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as fh:
                fh.write(body)
        return bulwark.scan(d, only=only, market=market)["candidates"]


class EveryRule(unittest.TestCase):
    """Each rule fires on its vulnerable case and stays silent on its decoy (scripts/rule_cases.py)."""

    def test_cases_cover_every_rule(self):
        import rule_cases
        covered = {c[0] for c in rule_cases.CASES} | {"env-file-tracked"}  # tracked .env needs git: own test below
        self.assertEqual(sorted(all_rule_ids() - covered), [], "rules without a vulnerable+decoy case")

    def test_vulnerable_and_decoy(self):
        import rule_cases
        for rule, vuln, safe in rule_cases.CASES:
            with self.subTest(rule=rule):
                hit = {c["rule"] for c in scan_tree(vuln, market=ALL_MARKETS)}
                self.assertIn(rule, hit, "missed vulnerable case")
                fp = [c for c in scan_tree(safe, market=ALL_MARKETS) if c["rule"] == rule]
                self.assertEqual(fp, [], "fired on decoy")

    def test_no_raw_secret_in_any_case_output(self):
        import rule_cases
        for rule, vuln, _ in rule_cases.CASES:
            for c in scan_tree(vuln):
                if c["rule"].startswith("secret-") or c["cwe"] in bulwark.SECRET_CWES:
                    for body in vuln.values():
                        for m in bulwark.QUOTED.finditer(body):
                            v = m.group(2)
                            if len(v) >= 12 and not v.startswith(("http", "SELECT", "-----")) and " " not in v:
                                self.assertNotIn(v, c["snippet"], "%s leaked %s…" % (c["rule"], v[:4]))

    def test_env_file_tracked_needs_git(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, ".env"), "w").write("PORT=1\n")
            open(os.path.join(d, ".env.example"), "w").write("PORT=\n")
            self.assertNotIn("env-file-tracked", {c["rule"] for c in bulwark.scan(d)["candidates"]})  # not a repo
            subprocess.run(["git", "-C", d, "init", "-q"], check=True)
            subprocess.run(["git", "-C", d, "add", "-A"], check=True)
            tracked = [c for c in bulwark.scan(d)["candidates"] if c["rule"] == "env-file-tracked"]
            self.assertEqual([c["file"] for c in tracked], [".env"])  # .env.example is not a leak


class Boundaries(unittest.TestCase):
    def run_cli(self, *args, cwd=None):
        import subprocess
        return subprocess.run([sys.executable, os.path.join(HERE, "bulwark.py")] + list(args), cwd=cwd,
                              capture_output=True, text=True)

    def test_changed_mode_refuses_unusable_ref(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "a.py"), "w").write("os.system(cmd)\n")
            r = self.run_cli("scan", d, "--changed", "HEAD")  # no git: an empty diff must not look clean
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("not a commit", r.stderr)
            for args in (["init", "-q"], ["add", "."], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"]):
                subprocess.run(["git", "-C", d] + args, check=True, capture_output=True)
            self.assertEqual(self.run_cli("scan", d, "--changed", "no-such-ref").returncode, 2)
            r = self.run_cli("scan", d, "--changed", "HEAD")
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_init_is_idempotent_and_latest_reports_missing(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(self.run_cli("latest", ".", cwd=d).returncode, 1)
            first = self.run_cli("init", ".", cwd=d).stdout.strip()
            open(os.path.join(d, ".bulwark", ".gitignore"), "w").write("*\n# custom\n")
            self.run_cli("init", ".", cwd=d)
            self.assertIn("custom", open(os.path.join(d, ".bulwark", ".gitignore")).read())  # never overwritten
            open(os.path.join(d, first, "findings.json"), "w").write('{"findings": []}')
            self.assertTrue(self.run_cli("latest", ".", cwd=d).stdout.strip().endswith("findings.json"))

    def test_render_rejects_invalid(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "f.json")
            open(p, "w").write('{"findings": [{"id": "BW-1", "kind": "bug"}]}')
            r = self.run_cli("render", p)
            self.assertEqual(r.returncode, 1)
            self.assertIn("kind must be", r.stderr)
            self.assertFalse(os.path.exists(os.path.join(d, "REPORT.md")))
            f = Render().finding()
            for bad in ({"findings": [dict(f, evidence="a.js:1 -> a.js:3")]}, {"findings": ["BW-1"]},
                        {"meta": "x", "findings": [f]}, {"meta": {"authz_matrix": [["GET", "/x"]]}, "findings": [f]},
                        {"meta": {"coverage": {"scanned": [["src"]]}}, "findings": [f]}, {"findings": [dict(f, title=3)]}):
                open(p, "w").write(json.dumps(bad))
                r = self.run_cli("render", p)
                self.assertEqual(r.returncode, 1, (bad, r.stderr))
                self.assertIn("findings.json is invalid", r.stderr)
                self.assertNotIn("Traceback", r.stderr)

    def test_skips_binary_large_minified_and_vendor(self):
        key = "const k = '" + "sk" + "_live_" + "51AbCdEfGhIjKlMnOpQrStUv" + "';\n"
        files = {"node_modules/x/i.js": key, "app.min.js": key, "Pods/a.swift": key, "ok.js": key}
        rules = {(c["file"]) for c in scan_tree(files) if c["rule"] == "secret-stripe-live"}
        self.assertEqual(rules, {"ok.js"})
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "big.js"), "w").write(key + "x" * 1_100_000)
            open(os.path.join(d, "bin.dat"), "wb").write(b"\x00\x01" + key.encode())
            self.assertEqual(bulwark.scan(d)["candidates"], [])

    def test_secrets_in_comments_still_reported_code_rules_are_not(self):
        key = "sk" + "_live_" + "51AbCdEfGhIjKlMnOpQrStUv"
        hits = {c["rule"] for c in scan_tree({"a.js": "// old key: " + key + "\n// exec(`rm ${x}`)\n"})}
        self.assertIn("secret-stripe-live", hits)
        self.assertNotIn("cmd-js-exec", hits)

    def test_sanitizer_on_line_lowers_confidence_but_keeps_lead(self):
        c = scan_tree({"W.kt": 'web.loadUrl(resolveHelpUrl(intent.data?.getQueryParameter("page")))\n',
                       "a.js": "res.send('Hi ' + escape(req.query.name));\nres.send('Hi ' + req.query.name);\n"})
        got = {(x["rule"], x["line"]): x["confidence"] for x in c}
        self.assertEqual(got.get(("android-webview-intent-url", 1)), "low")
        self.assertEqual(got.get(("xss-reflected", 1)), "low")
        self.assertEqual(got.get(("xss-reflected", 2)), "medium")

    def test_no_rule_echoes_a_secret_from_its_line(self):
        sk = "sk_" + "live_" + "51Hx9qLmN3pQrStUvWxYz0123AbCdEfGh"
        ak1, ak2 = "AKIA" + "Z7QW3RT5YU6IOP2L", "AKIA" + "Q1QW3RT5YU6IOP9Z"
        c = scan_tree({"A.swift": 'UserDefaults.standard.set("%s", forKey: "apiToken")\n' % sk,
                       "B.kt": 'prefs.edit().putString("token", "%s").apply()\nLog.d("t", "%s")\n' % (sk, sk),
                       "conf.txt": "STRIPE=%s AWS=%s\nKEYS=%s,%s\n" % (sk, ak1, ak1, ak2),
                       "Dockerfile": 'FROM node:20\nENV JWT_SECRET=supersecretvalue123 NODE_ENV=production\n'
                                     'ENV DB_PASSWORD="my secret pass"\nUSER node\n'})
        dump = json.dumps(c)
        for raw in (sk, ak1, ak2, "supersecretvalue123", "my secret pass"):
            self.assertNotIn(raw, dump)
        self.assertEqual(len([x for x in c if x["rule"] == "secret-aws-access-key" and x["line"] == 2]), 2)
        self.assertTrue({"ios-userdefaults-secret", "android-prefs-secret", "docker-secret-env"} <= {x["rule"] for x in c})

    def test_django_routes_and_virtualenv_detection(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "config", "env"))
            os.makedirs(os.path.join(d, "myenv"))
            open(os.path.join(d, "urls.py"), "w").write('urlpatterns = [\n    path("admin/", admin.site.urls),\n    re_path(r"^x/$", v),\n]\n')
            open(os.path.join(d, "config", "env", "prod.py"), "w").write("os.system(cmd)\n")
            open(os.path.join(d, "myenv", "pyvenv.cfg"), "w").write("home = /usr/bin\n")
            open(os.path.join(d, "myenv", "lib.py"), "w").write("os.system(cmd)\n")
            routes = bulwark.inventory(d)["routes"]
            self.assertEqual(sorted(r["path"] for r in routes), ["^x/$", "admin/"])
            files = {x["file"] for x in bulwark.scan(d)["candidates"] if x["rule"] == "cmd-py"}
            self.assertEqual(files, {"config/env/prod.py"})

    def test_legal_signup_forms_across_ui_stacks(self):
        rn = 'export function SignUp() { const onSignUp = () => auth().createUserWithEmailAndPassword(e, p);\n' \
             '  return <TextInput secureTextEntry />; }\n'
        xml = '<LinearLayout><EditText android:inputType="textPassword"/><Button android:onClick="onRegister"/></LinearLayout>\n'
        for files, want in (({"src/SignUpScreen.tsx": rn}, "src/SignUpScreen.tsx"),
                            ({"src/SignUp.js": rn}, "src/SignUp.js"),
                            ({"app/src/main/res/layout/activity_register.xml": xml}, "app/src/main/res/layout/activity_register.xml")):
            got = {c["file"] for c in scan_tree(files, market=ALL_MARKETS) if c["rule"] == "legal-signup-no-consent"}
            self.assertEqual(got, {want}, files)
        login = '<form action="/login"><input name="email"><input type="password" name="pw"></form><a href="/signup">Sign up</a>\n'
        self.assertEqual([c["rule"] for c in scan_tree({"views/login.html": login}, market=ALL_MARKETS) if c["kind"] == "legal"], [])

    def test_jurisdiction_signals_and_applies(self):
        with tempfile.TemporaryDirectory() as d:
            def put(name, body):
                full = os.path.join(d, name)
                os.makedirs(os.path.dirname(full), exist_ok=True)
                with open(full, "w", encoding="utf-8") as fh:
                    fh.write(body)
            put("index.html", '<html lang="en-US"><p>$9.99</p></html>\n')
            put("api.js", 'throw new Error("사용자를 찾을 수 없음");\nconsole.log("결제 완료");\n')  # developer strings
            put("infra.tf", 'region = "ap-northeast-2"\n')
            j = bulwark.jurisdiction(d)
            self.assertEqual(j["applied"], ["US", "US-CA"])  # US brings in California; Korean errors don't make it KR
            put("ja.html", '<html lang="ja"><p>こんにちは</p><p>1200円</p></html>\n')
            j = bulwark.jurisdiction(d)
            self.assertEqual((j["markets"], j["applied"], j["not_covered"]), (["JP", "US", "US-CA"], ["US", "US-CA"], ["JP"]))
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "Info.plist"), "w") as fh:
                fh.write(rule_cases_plist("<key>CFBundleDevelopmentRegion</key><string>ko</string>"))
            j = bulwark.jurisdiction(d)
            self.assertIn({"jurisdiction": "KR", "kind": "store-config"}, [{k: s[k] for k in ("jurisdiction", "kind")} for s in j["signals"]])
            self.assertEqual(j["platforms"], ["APPLE"])

    def test_legal_scope_is_the_published_markets(self):
        app = {"S.kt": "var marketingEmails by remember { mutableStateOf(true) }\n"
                       "analytics.setUserProperty(\"email\", email)\n", "AndroidManifest.xml": "<manifest/>\n"}
        with tempfile.TemporaryDirectory() as d:
            for name, body in app.items():
                with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                    fh.write(body)
            # no signals: no country's law, only the store the app ships to
            r = bulwark.scan(d)
            self.assertEqual(r["jurisdiction"]["decision"], "undetermined")
            legal = {c["rule"]: c["jurisdictions"] for c in r["candidates"] if c["kind"] == "legal"}
            self.assertEqual(legal, {"legal-pii-to-analytics": ["GOOGLE-PLAY"]})
            self.assertEqual(r["jurisdiction"]["legal_leads_out_of_scope"], {"legal-prechecked-consent-state": 1})
            # the user names the market: its law comes back, narrowed to it
            r = bulwark.scan(d, market=["KR"])
            self.assertEqual(r["jurisdiction"]["decision"], "specified")
            legal = {c["rule"]: c["jurisdictions"] for c in r["candidates"] if c["kind"] == "legal"}
            self.assertEqual(legal, {"legal-prechecked-consent-state": ["KR"], "legal-pii-to-analytics": ["GOOGLE-PLAY", "KR"]})
        # several markets at once: each applies; other laws stay out
        shop = {"views/shop.html": '<html lang="ko"><a href="/cart">장바구니</a> <span>12,000원</span> <span>€9,90</span>'
                                   ' <a href="/datenschutz">Datenschutzerklärung</a></html>\n',
                "views/s.html": '<input type="checkbox" name="marketing" checked>\n'}
        c = scan_tree(shop)
        self.assertEqual(next(x for x in c if x["rule"] == "legal-prechecked-consent")["jurisdictions"], ["EU", "KR"])
        self.assertIn("legal-kr-ecommerce-identity", {x["rule"] for x in c})
        c = scan_tree(shop, market=["EU"])  # the user says EU only: Korean store-identity law is not applied
        self.assertNotIn("legal-kr-ecommerce-identity", {x["rule"] for x in c})
        self.assertEqual(next(x for x in c if x["rule"] == "legal-prechecked-consent")["jurisdictions"], ["EU"])

    def test_market_option(self):
        self.assertEqual(bulwark.parse_market("kr, eu"), ["EU", "KR"])
        for bad in ("", "korea", "K1"):
            with self.assertRaises(ValueError):
                bulwark.parse_market(bad)
        with tempfile.TemporaryDirectory() as d:
            r = self.run_cli("scan", d, "--market", "KR,US")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["jurisdiction"]["applied"], ["KR", "US", "US-CA"])
            self.assertEqual(self.run_cli("inventory", d, "--market", "korea").returncode, 2)

    def test_sample_markets(self):
        want = {"web-node-shop": (["KR"], []), "web-python-notes": (["EU"], []),
                "ios-wallet": (["US", "US-CA"], ["APPLE"]), "android-health": ([], ["GOOGLE-PLAY"])}
        for sample, (applied, platforms) in want.items():
            j = bulwark.jurisdiction(os.path.join(SAMPLES, sample))
            self.assertEqual((j["applied"], j["platforms"]), (applied, platforms), sample)

    def test_test_paths_are_marked(self):
        c = scan_tree({"tests/test_a.py": "os.system(cmd)\n", "app/a.py": "os.system(cmd)\n"})
        self.assertEqual({x["file"]: x["in_test"] for x in c if x["rule"] == "cmd-py"},
                         {"tests/test_a.py": True, "app/a.py": False})

    def test_malformed_structured_files_do_not_crash(self):
        files = {"AndroidManifest.xml": "<manifest><application", "Info.plist": "<plist><dict><key>x",
                 "res/xml/network_security_config.xml": "<<<", ".github/workflows/w.yml": ":\n  - [", "firestore.rules": "allow"}
        scan_tree(files)  # must not raise


class Render(unittest.TestCase):
    def finding(self, **kw):
        f = {"id": "BW-001", "kind": "vulnerability", "title": "SQLi", "severity": "critical", "confidence": "high",
             "cwe": "CWE-89", "location": {"file": "a.js", "line": 3, "symbol": "h"},
             "evidence": {"source": "a.js:1 req.query.q", "sink": "a.js:3 db.all", "guards": "none"},
             "scenario": "GET /?q=' OR 1=1--", "impact": "dump db", "fix": "bind params", "status": "open",
             "verification": "finding-verifier: TRUE_POSITIVE (a.js:3 unbound)"}
        f.update(kw)
        return f

    def test_validate_rejects_unevidenced_vulnerability(self):
        errs = bulwark.validate({"findings": [self.finding(evidence={}, scenario="")]})
        self.assertTrue(any("evidence.source" in e for e in errs) and any("scenario" in e for e in errs))
        self.assertTrue(bulwark.validate({"findings": [self.finding(severity="info")]}))
        self.assertTrue(any("verification" in e for e in bulwark.validate({"findings": [self.finding(verification="")]})))
        self.assertEqual(bulwark.validate({"findings": [self.finding()]}), [])

    def test_render_outputs(self):
        doc = {"meta": {"target": "demo", "authz_matrix": [{"method": "GET", "endpoint": "/x", "authn": "none", "authz": "none"}],
                        "coverage": {"scanned": ["src/"], "candidates_total": 3, "candidates_confirmed": 1, "candidates_rejected": 2}},
               "findings": [self.finding(), self.finding(id="BW-002", kind="hardening", severity="low", title="No CSP",
                                                         evidence={}, scenario="", status="accepted-risk")]}
        with tempfile.TemporaryDirectory() as d:
            md, sf = bulwark.render(doc, d)
            text = open(md).read()
            self.assertIn("Not release-ready", text)
            self.assertIn("Authorization matrix", text)
            sar = json.load(open(sf))
            self.assertEqual(sar["version"], "2.1.0")
            self.assertEqual(len(sar["runs"][0]["results"]), 2)
            self.assertIn("suppressions", sar["runs"][0]["results"][1])
        lg = {"id": "BW-003", "kind": "legal", "title": "Marketing consent pre-checked", "severity": "medium", "confidence": "high",
              "location": {"file": "views/signup.ejs", "line": 9}, "jurisdictions": ["KR"],
              "legal_basis": [{"law": "개인정보 보호법", "provision": "제22조제1항제7호", "verified": True, "jurisdiction": "KR",
                               "source": "https://www.law.go.kr/법령/개인정보보호법"},
                              {"law": "시행령", "provision": "제17조", "verified": False, "jurisdiction": "KR"}],
              "evidence": {"observed": "views/signup.ejs:9 `checked`"}, "fix": "remove `checked`", "status": "open"}
        jd = {"decision": "determined", "markets": ["KR"], "applied": ["KR"], "not_covered": [], "platforms": [],
              "signals": ["KR · currency · views/product.ejs:3 12,000원"]}
        v = lambda meta_jd, f: bulwark.validate({"meta": {"jurisdiction": meta_jd}, "findings": [f]})  # noqa: E731
        self.assertTrue(any("meta.jurisdiction" in e for e in bulwark.validate({"findings": [lg]})))
        self.assertTrue(any("decision" in e for e in v(dict(jd, decision="assumed"), lg)))  # no more assumed markets
        # scope: a law outside the published markets is refused, finding- and citation-level
        self.assertTrue(any("outside the published" in e for e in v(dict(jd, markets=["EU"], applied=["EU"]), lg)))
        self.assertTrue(any("not a published market" in e for e in v(jd, dict(lg, legal_basis=[dict(lg["legal_basis"][0], jurisdiction="EU")]))))
        und = dict(jd, decision="undetermined", markets=[], applied=[], platforms=["GOOGLE-PLAY"])
        self.assertTrue(any("outside the published" in e for e in v(und, lg)))  # undetermined: no country law at all
        play = dict(lg, jurisdictions=["GOOGLE-PLAY"], legal_basis=[{"law": "Google Play User Data policy", "provision": "account deletion",
                                                                    "verified": True, "jurisdiction": "GOOGLE-PLAY",
                                                                    "source": "https://support.google.com/googleplay/android-developer/answer/13327111"}])
        self.assertEqual(v(und, play), [])
        # not-covered market researched on the web: verified needs source + date; a failed search stays unverified
        jp = dict(jd, markets=["JP"], applied=[], not_covered=["JP"])
        web = {"law": "個人情報保護法", "provision": "第27条", "verified": True, "jurisdiction": "JP", "checked_via": "web",
               "source": "https://laws.e-gov.go.jp/law/415AC0000000057"}
        self.assertTrue(any("checked" in e for e in v(jp, dict(lg, jurisdictions=["JP"], legal_basis=[web]))))
        self.assertEqual(v(jp, dict(lg, jurisdictions=["JP"], legal_basis=[dict(web, checked="2026-12-13")])), [])
        self.assertEqual(v(jp, dict(lg, jurisdictions=["JP"], legal_basis=[dict(web, verified=False, source="")])), [])
        for bad, msg in ((dict(lg, legal_basis=[]), "legal_basis"), (dict(lg, jurisdictions=[]), "jurisdictions"),
                         (dict(lg, evidence={}), "evidence.observed"), (dict(lg, severity="high"), "verification"),
                         (dict(lg, legal_basis=[{"law": "x", "provision": "1", "verified": True}]), "needs a 'source'")):
            self.assertTrue(any(msg in e for e in bulwark.validate({"meta": {"jurisdiction": jd}, "findings": [bad]})), msg)
        ldoc = {"meta": dict(doc["meta"], jurisdiction=jd), "findings": doc["findings"] + [lg]}
        self.assertEqual(bulwark.validate(ldoc), [])
        with tempfile.TemporaryDirectory() as d:
            md, sf = bulwark.render(ldoc, d)
            with open(md, encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("## Legal & compliance", text)
            self.assertIn("**Legal:**", text)
            self.assertIn("not verified", text)  # the unverified basis is labelled
            self.assertIn("Only the law of these markets", text)
            self.assertNotIn("BW-003", text.split("## Fix first")[1].split("##")[0])  # security fix-first list stays security-only
            with open(sf, encoding="utf-8") as fh:
                runs = json.load(fh)["runs"]
            self.assertEqual([r["tool"]["driver"]["name"] for r in runs], ["bulwark", "bulwark-legal"])
            self.assertEqual([r["message"]["text"][:8] for r in runs[1]["results"]], ["[BW-003]"])
        doc["findings"][0]["status"] = "fixed"
        with tempfile.TemporaryDirectory() as d:
            _, sf = bulwark.render(doc, d)  # fixed findings leave the SARIF so code scanning closes the alert
            self.assertEqual([r["message"]["text"][:8] for r in json.load(open(sf))["runs"][0]["results"]], ["[BW-002]"])



def scan_dir(files, market=None):
    with tempfile.TemporaryDirectory() as d:
        for name, body in files.items():
            full = os.path.join(d, name)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as fh:
                fh.write(body)
        return bulwark.scan(d, market=market)


class StructuredEvidence(unittest.TestCase):
    """Generalised regressions from the 1.3 blind review (values, cross-artifact evidence, evidence model)."""

    def test_password_min_length_records_the_value(self):  # partial-hit type 1
        for n, flagged in ((4, True), (5, True), (7, True), (8, False), (12, False)):
            r = scan_dir({"config/security/auth.json": json.dumps({"password": {"minLength": n, "requireMfa": True}})})
            c = [x for x in r["candidates"] if x["rule"] == "config-password-min-length"]
            self.assertEqual(bool(c), flagged, n)
            if flagged:
                self.assertEqual(c[0]["observed"]["value"], str(n))
                self.assertIn("8 characters", c[0]["baseline"])
            else:
                self.assertIn("password-min-length", {p["control"] for p in r["passed_checks"]})

    def test_session_lifetimes_are_separate_controls_with_units(self):  # partial-hit type 2
        policy = {"session": {"accessTokenTtl": "18h", "refreshTokenTtl": "400d", "refreshRotation": False,
                              "revokeOnPasswordChange": False},
                  "passwordReset": {"tokenTtlHours": 12, "reusable": True}}
        r = scan_dir({"config/security/auth.json": json.dumps(policy, indent=2)})
        got = {c["rule"]: c for c in r["candidates"] if c["rule"].startswith("config-")}
        for rule in ("config-access-token-lifetime", "config-refresh-token-lifetime", "config-refresh-rotation-off",
                     "config-no-revoke-on-password-change", "config-reset-token-lifetime", "config-reset-token-reusable"):
            self.assertIn(rule, got)
        self.assertEqual(got["config-access-token-lifetime"]["observed"]["seconds"], 18 * 3600)
        self.assertEqual(got["config-refresh-token-lifetime"]["observed"]["unit"], "400 days")
        # ISO-8601 and unit-in-key forms; short lifetimes pass
        r = scan_dir({"auth.yaml": "jwt:\n  access_token_ttl: PT15M\n  refresh_ttl_days: 14\n"})
        self.assertFalse([c for c in r["candidates"] if c["rule"].startswith("config-") and "lifetime" in c["rule"]])
        self.assertTrue({"access-lifetime", "refresh-lifetime"} <= {p["control"] for p in r["passed_checks"]})

    def test_notice_vs_collected_fields(self):  # partial-hit type 3
        register = "field,purpose,required\nemail,account,yes\nmobile,delivery,yes\noccupation,eligibility,yes\n"
        notice_ok = "# 개인정보처리방침\n수집 항목: 이메일, 휴대폰 번호, 직업\n"
        notice_gap = "# 개인정보처리방침\n회사는 이메일과 휴대폰 번호만 수집합니다.\n"
        r = scan_dir({"site/privacy.md": notice_gap, "docs/data-fields-register.csv": register}, market=["KR"])
        gap = [c for c in r["candidates"] if c["rule"] == "legal-notice-field-gap"]
        self.assertEqual(len(gap), 1)
        self.assertEqual([m["category"] for m in gap[0]["missing"]], ["employment"])
        self.assertEqual(gap[0]["missing"][0]["fields"], ["occupation"])
        self.assertEqual(gap[0]["missing"][0]["collected_at"], "docs/data-fields-register.csv:4")
        self.assertEqual(gap[0]["notice"], {"file": "site/privacy.md", "limiting_line": 2})  # "…만 수집합니다"
        self.assertEqual(sorted(gap[0]["covered"]), ["email", "phone"])  # aliases (mobile ~ 휴대폰) count as named
        r = scan_dir({"site/privacy.md": notice_ok, "docs/data-fields-register.csv": register}, market=["KR"])
        self.assertFalse([c for c in r["candidates"] if c["rule"] == "legal-notice-field-gap"])
        self.assertIn("notice-covers-collected-fields", {p["control"] for p in r["passed_checks"]})

    def test_public_assets_vs_public_customer_documents(self):  # T02
        r = scan_dir({"deploy/storage.json": json.dumps({"buckets": [
            {"name": "product-photos", "publicRead": True}, {"name": "support-documents", "publicRead": True}]}, indent=2)})
        hits = [c for c in r["candidates"] if c["rule"] == "config-public-sensitive-storage"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["line"], 9)  # publicRead of the support-documents entry
        self.assertIn("public-storage", {p["control"] for p in r["passed_checks"]})

    def test_production_config_wins_over_qa(self):  # T06
        r = scan_dir({"deploy/prod/app.yaml": "app:\n  debug: true\n", "qa/app.override.yaml": "app:\n  debug: true\n",
                      "config/production.json": json.dumps({"auth": {"admin": {"mfaRequired": False}}}),
                      "qa/auth.json": json.dumps({"auth": {"admin": {"mfaRequired": False}}})})
        dbg = {c["file"] for c in r["candidates"] if c["rule"] == "config-production-debug"}
        self.assertEqual(dbg, {"deploy/prod/app.yaml"})  # QA overrides are not production
        mfa = {c["file"]: c.get("environment") for c in r["candidates"] if c["rule"] == "config-privileged-mfa-off"}
        self.assertEqual(mfa, {"config/production.json": None, "qa/auth.json": "non-production"})

    def test_values_not_secrets_are_echoed(self):  # T07
        r = scan_dir({"deploy/app.env.sample": "ANALYTICS_ID=G-AB12CD34EF\nSESSION_COOKIE_SECURE=false\n",
                      "config/session.json": json.dumps({"session": {"cookie": {"secure": False, "httpOnly": True}}})})
        self.assertFalse([c for c in r["candidates"] if c["rule"].startswith("secret-") and "G-AB12" in c["snippet"]])
        self.assertIn("config-cookie-not-secure", {c["rule"] for c in r["candidates"]})

    def test_licenses(self):  # T12
        inv = "name,license,notice_included\nfast-json,MIT,yes\nicons,CC-BY-4.0,no\nreadline-lib,GPL-3.0,yes\n"
        r = scan_dir({"docs/third-party-licenses.csv": inv})
        got = {(c["rule"], c["component"]) for c in r["candidates"] if c["rule"].startswith("license-")}
        self.assertEqual(got, {("license-notice-missing", "icons"), ("license-copyleft-review", "readline-lib")})
        self.assertIn("license-notice", {p["control"] for p in r["passed_checks"]})  # MIT with notice passes
        self.assertTrue(all(c["jurisdictions"] == ["LICENSE"] for c in r["candidates"] if c["rule"].startswith("license-")))

    def test_vendor_region_is_not_a_market(self):  # T09
        r = scan_dir({"views/home.html": '<html lang="ko"><p>안녕하세요</p><p>12,000원</p></html>\n',
                      "config/vendors.json": json.dumps({"analytics": {"region": "us-east-1", "country": "US"}}),
                      "docs/vendors.md": "Vendor A processes data in the United States under the CCPA.\n"})
        self.assertEqual(r["jurisdiction"]["markets"], ["KR"])

    def test_platform_listing_vs_code(self):
        r = scan_dir({"App/Main.swift": "import SwiftUI\n"})
        self.assertEqual(r["jurisdiction"]["platform_evidence"], {"APPLE": "code"})
        r = scan_dir({"App/Main.swift": "import SwiftUI\n", "web/index.html": '<a href="https://apps.apple.com/kr/app/id123456">App</a>\n'})
        self.assertEqual(r["jurisdiction"]["platform_evidence"], {"APPLE": "store-listing"})


    def test_ordinary_files_are_not_misread(self):  # false-positive guards from review
        r = scan_dir({"package.json": json.dumps({"name": "@acme/x", "publishConfig": {"access": "public"}}),
                      "products/config.json": json.dumps({"app": {"debug": True}}),
                      "config/auth.json": json.dumps({"auth": {"accessLogMaxAge": "90d"}}),
                      "config/cors.json": json.dumps({"cors": {"origin": "https://*.acme.com", "credentials": True}}),
                      "deploy/headers.conf": "server {\n  add_header Content-Security-Policy \"style-src 'self' 'unsafe-inline'; script-src 'self'\";\n}\n",
                      "site/privacy-policy.md": "We collect your email and username only.\n",
                      "src/PrivacySettings.tsx": "export const PrivacySettings = () => null;\n",
                      "views/signup.html": '<input name="email"><input name="username">\n'}, market=["US"])
        self.assertEqual([c["rule"] for c in r["candidates"] if c["rule"].startswith(("config-", "legal-notice"))], [])
        r = scan_dir({"config/development.json": json.dumps({"session": {"cookie": {"secure": False}}})})
        self.assertEqual([c.get("environment") for c in r["candidates"] if c["rule"] == "config-cookie-not-secure"], ["non-production"])

    def test_value_forms_still_caught(self):
        r = scan_dir({"deploy/headers.conf": "server {\n  add_header Content-Security-Policy \"script-src 'self' 'unsafe-inline'\";\n}\n",
                      "config/cors.json": json.dumps({"cors": {"origins": ["*"], "credentials": True}}),
                      "config/tls.json": json.dumps({"server": {"sslProtocols": ["TLSv1", "TLSv1.2"]}})})
        self.assertTrue({"config-weak-csp", "config-cors-credentials-any-origin", "config-obsolete-tls"} <= {c["rule"] for c in r["candidates"]})


class ReportModel(unittest.TestCase):
    """Evidence/verification model, effective dates, drafts and compatibility (T01, T05, T08, T13, T15)."""

    def base(self, **kw):
        f = Render().finding()
        f.update(kw)
        return f

    def test_evidence_types(self):  # T01
        cfg = self.base(evidence_type="effective_config", evidence_status="confirmed_configuration",
                        evidence={"observed": "deploy/storage.json:4 publicRead: true on customer documents"})
        self.assertEqual(bulwark.validate({"findings": [cfg]}), [])  # no source/sink needed for a confirmed setting
        self.assertTrue(any("evidence.source" in e for e in bulwark.validate({"findings": [self.base(evidence={})]})))
        bad = self.base(evidence_type="contract", evidence_status="confirmed_code", evidence={"observed": "openapi.yaml:9"})
        self.assertTrue(any("contract" in e for e in bulwark.validate({"findings": [bad]})))
        pend = self.base(id="BW-009", evidence_type="contract", evidence_status="needs_runtime", verification="",
                         evidence={"observed": "api/spec.yaml:9 no signature check declared"})
        doc = {"meta": {"target": "t"}, "findings": [pend]}
        self.assertEqual(bulwark.validate(doc), [])  # needs_runtime: no verification required, not a blocker
        with tempfile.TemporaryDirectory() as d:
            md, sf = bulwark.render(doc, d)
            with open(md, encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("## Needs runtime confirmation", text)
            self.assertNotIn("Not release-ready", text)
            with open(sf, encoding="utf-8") as fh:
                res = json.load(fh)["runs"][0]["results"][0]
            self.assertEqual(res["level"], "note")
            self.assertEqual(res["properties"]["evidence_status"], "needs_runtime")

    def test_atomic_checks(self):  # T05
        f = self.base(checks=[{"control": "callback signature", "verdict": "fail", "severity": "critical", "evidence": "openapi.yaml:9"},
                              {"control": "idempotency", "verdict": "fail", "severity": "high", "evidence": "openapi.yaml:10"}])
        self.assertEqual(bulwark.validate({"findings": [f]}), [])
        self.assertTrue(bulwark.validate({"findings": [self.base(checks=[{"control": "x", "verdict": "maybe"}])]}))
        with tempfile.TemporaryDirectory() as d:
            md, _ = bulwark.render({"meta": {}, "findings": [f]}, d)
            with open(md, encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("| idempotency | fail | high |", text)

    def test_effective_dates(self):  # T08
        jd = {"decision": "determined", "markets": ["KR"], "applied": ["KR"], "not_covered": [], "platforms": []}
        b = {"law": "개인정보 보호법", "provision": "제22조", "jurisdiction": "KR", "verified": True, "source": "https://law.go.kr",
             "effective_from": "2026-09-11", "effective_to": "2027-03-08", "source_type": "statute"}
        lg = {"id": "BW-1", "kind": "legal", "title": "t", "severity": "medium", "confidence": "high", "location": {"file": "a"},
              "jurisdictions": ["KR"], "legal_basis": [b], "evidence": {"observed": "a:1"}, "fix": "f"}
        v = lambda basis, date="2026-12-16": bulwark.validate({"meta": {"audit_date": date, "jurisdiction": jd},  # noqa: E731
                                                                "findings": [dict(lg, legal_basis=[basis])]})
        self.assertEqual(v(b), [])
        self.assertTrue(any("not yet in force" in e for e in v(dict(b, effective_from="2027-03-09", effective_to=None))))
        self.assertTrue(any("ended" in e for e in v(dict(b, effective_from="2025-10-02", effective_to="2026-09-10"))))
        self.assertEqual(v(dict(b, effective_from="2027-03-09", effective_to=None, verified=False)), [])  # future, unverified: allowed
        self.assertTrue(any("source_type" in e for e in v(dict(b, source_type="blog"))))

    def test_honest_drafts_and_coverage(self):  # T13
        f = self.base(verification_mode="same_model_refutation", verification="self-check: still exploitable")
        doc = {"meta": {"coverage": {"scanner": {"status": "not_run", "reason": "python3 unavailable in the host"}}}, "findings": [f]}
        self.assertEqual(bulwark.validate(doc), [])
        self.assertTrue(bulwark.validate({"meta": {"coverage": {"scanner": {"status": "not_run"}}}, "findings": [f]}))
        with tempfile.TemporaryDirectory() as d:
            md, sf = bulwark.render(doc, d)
            with open(md, encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("DRAFT — independent verification pending", text)
            self.assertIn("**Scanner:** not_run", text)
            with open(sf, encoding="utf-8") as fh:
                res = json.load(fh)["runs"][0]["results"][0]
            self.assertEqual(res["level"], "warning")
            self.assertTrue(res["message"]["text"].startswith("[draft: not independently verified]"))
        # a renderer refusal keeps the work as a draft, never as REPORT.md
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "findings.json")
            with open(p, "w", encoding="utf-8") as fh:
                json.dump({"findings": [self.base(evidence={})]}, fh)
            r = Boundaries().run_cli("render", p)
            self.assertEqual(r.returncode, 1)
            self.assertTrue(os.path.exists(os.path.join(d, "REPORT.draft.md")))
            self.assertFalse(os.path.exists(os.path.join(d, "REPORT.md")))

    def test_license_findings_render_and_contract_gate(self):
        jd = {"decision": "determined", "markets": ["KR"], "applied": ["KR"], "not_covered": [], "platforms": []}
        lic = {"id": "BW-7", "kind": "legal", "title": "Missing MIT notice", "severity": "low", "confidence": "high",
               "location": {"file": "docs/third-party-licenses.csv", "line": 3}, "jurisdictions": ["LICENSE"],
               "legal_basis": [{"law": "MIT License", "provision": "notice condition", "jurisdiction": "LICENSE", "verified": False}],
               "evidence": {"observed": "docs/third-party-licenses.csv:3 notice=no"}, "fix": "ship the notice"}
        self.assertEqual(bulwark.validate({"meta": {"jurisdiction": jd}, "findings": [lic]}), [])
        self.assertEqual(bulwark.validate({"meta": {"jurisdiction": dict(jd, decision="undetermined", markets=[], applied=[])},
                                           "findings": [lic]}), [])
        c = self.base(evidence_type="contract", evidence={"observed": "api/spec.yaml:9"})
        self.assertTrue(any("needs_runtime" in e for e in bulwark.validate({"findings": [c]})))

    def test_codex_agents_toml(self):
        files = bulwark.codex_agents(os.path.dirname(HERE))
        self.assertEqual(sorted(files), ["bulwark-finding-verifier.toml", "bulwark-security-hunter.toml"])
        for t in files.values():
            self.assertIn('sandbox_mode = "read-only"', t)
            self.assertIn("developer_instructions = \'\'\'", t)

    def test_legacy_report_unchanged(self):  # T15
        legacy = {"meta": {"target": "old"}, "findings": [self.base()]}  # 1.3 shape: no evidence/verification-mode fields
        self.assertEqual(bulwark.validate(legacy), [])
        with tempfile.TemporaryDirectory() as d:
            md, sf = bulwark.render(legacy, d)
            with open(md, encoding="utf-8") as fh:
                text = fh.read()
            self.assertNotIn("DRAFT", text)
            self.assertIn("Not release-ready", text)
            with open(sf, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["runs"][0]["results"][0]["level"], "error")


if __name__ == "__main__":
    unittest.main(verbosity=1)
