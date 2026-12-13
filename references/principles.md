# Security principles (the checklist behind every check)

Every finding and every fix should trace back to one of these. When a specific checklist item doesn't
cover a situation, reason from here.

| # | Principle | What it means in code | Typical violation |
|---|---|---|---|
| P1 | **Never trust the client** | Every check that matters runs on the server (or in rules the server enforces). Mobile apps, SPAs, request headers, hidden fields, JWT claims you didn't verify — all attacker-controlled. | Price from request body; `isPremium` in UserDefaults; role in `X-Role` header; admin UI hidden but API open. |
| P2 | **Complete mediation** | Every request to every protected resource is authenticated *and* authorized for *that object* — not once per session, not only in the UI. | IDOR: `/orders/:id` checks login but not ownership. |
| P3 | **Least privilege** | Each user, token, service account, container, CI job and DB role gets only what it needs. | Service-role key in the app; CI `permissions: write-all`; container as root; DB user is superuser. |
| P4 | **Secure defaults / fail closed** | Absent config means deny. Errors deny. New routes are protected unless explicitly public. | `catch { next() }` in auth middleware; `allowBackup` default true; Firebase test mode. |
| P5 | **Defense in depth** | Assume one control fails; a second one limits damage. | Single regex filter as the only XSS defense, no CSP; no rate limit behind a weak password policy. |
| P6 | **Minimize attack surface** | Remove what isn't needed: debug endpoints, exported components, unused deps, open ports, verbose errors. | `/debug`, exported Android activities, Werkzeug debugger, `autoindex on`. |
| P7 | **Separate code from data** | Data never becomes code/syntax: parameterized SQL, argument arrays, contextual output encoding, safe parsers. | SQL/shell/template string building; `eval`; `pickle`/`yaml.load` on input. |
| P8 | **Validate at trust boundaries** | Validate type, length, range, format and allowlist at the boundary; canonicalize before checking (paths, URLs, Unicode). | Checking a path before `realpath`; validating URL host by `startsWith`. |
| P9 | **Use proven crypto, correctly** | Platform/library primitives (argon2id, AES-GCM, Ed25519, CryptoKit, Tink, libsodium), CSPRNG, keys in a KMS/Keychain/Keystore, TLS everywhere. | MD5 passwords; ECB; static IV; `Math.random()` tokens; keys in source. |
| P10 | **Secrets are not code** | No credentials in repo, image, app bundle, logs, URLs or client storage. Rotation must be possible. | `.env` committed; key in `Info.plist`/BuildConfig; token in logs. |
| P11 | **Keep security observable** | Log security events (auth success/fail, authz denials, admin actions) without sensitive values; alert on anomalies. | No audit of admin deletes; passwords in logs. |
| P12 | **Handle the exceptional** | Timeouts, size limits, error paths, partial failures, races and retries are designed, not accidental (OWASP A10:2025). | Unbounded upload; check-then-act race on balance; exception leaks stack. |
| P13 | **Integrity of the supply chain** | Pin and verify dependencies, actions and base images; review install scripts; lockfiles committed. | `@main` actions; `latest` tags; no lockfile; `curl | sh`. |
| P14 | **Privacy by design** | Collect the minimum, keep it the shortest time, protect it at rest, let users delete it. | Health/location data in plaintext backups; analytics with PII. |

## Trust boundaries to always identify

- Internet → edge (CDN/LB/WAF) → web/API server
- Browser JS ↔ server (the browser is untrusted, including your own SPA code)
- Mobile app ↔ backend (the app binary is public, the device may be rooted/jailbroken)
- Other apps on the device ↔ your app (deep links, intents, content providers, pasteboard, app groups)
- Web content ↔ native code (WebView JS bridges)
- Server ↔ third-party APIs/webhooks (inbound webhooks are untrusted until signature-verified)
- Server ↔ database / BaaS (rules are the *only* barrier when clients talk to Firebase/Supabase directly)
- CI/CD ↔ forks and PR authors; build ↔ package registries
- User content ↔ LLM ↔ tools (prompt injection crosses this boundary)
- Tenant A ↔ tenant B in multi-tenant systems

## Standards map (use these tags in findings)

- **OWASP Top 10:2025** — A01 Broken Access Control (incl. SSRF) · A02 Security Misconfiguration ·
  A03 Software Supply Chain Failures · A04 Cryptographic Failures · A05 Injection · A06 Insecure Design ·
  A07 Authentication Failures · A08 Software or Data Integrity Failures · A09 Security Logging & Alerting Failures ·
  A10 Mishandling of Exceptional Conditions
- **OWASP API Security Top 10:2023** — API1 BOLA · API2 Broken Authentication · API3 BOPLA (excessive data exposure +
  mass assignment) · API4 Unrestricted Resource Consumption · API5 BFLA · API6 Unrestricted Access to Sensitive Business
  Flows · API7 SSRF · API8 Security Misconfiguration · API9 Improper Inventory Management · API10 Unsafe Consumption of APIs
- **OWASP MASVS v2** — MASVS-STORAGE · -CRYPTO · -AUTH · -NETWORK · -PLATFORM · -CODE · -RESILIENCE · -PRIVACY
- **OWASP Top 10 for LLM Applications 2025** — LLM01 Prompt Injection · LLM02 Sensitive Information Disclosure ·
  LLM03 Supply Chain · LLM04 Data and Model Poisoning · LLM05 Improper Output Handling · LLM06 Excessive Agency ·
  LLM07 System Prompt Leakage · LLM08 Vector and Embedding Weaknesses · LLM09 Misinformation · LLM10 Unbounded Consumption
- **CWE** — always give the single most specific Base/Variant CWE for the weakness (e.g. CWE-89, not CWE-74).
