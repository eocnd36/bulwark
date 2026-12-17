---
name: secure-coding
description: Secure-by-default rules to apply while writing or changing code that touches authentication, sessions, passwords, authorization/ownership checks, user input, SQL/NoSQL queries, shell commands, file paths or uploads, server-side URL fetching, HTML rendering, redirects, cryptography or random tokens, secrets/API keys, payments or in-app purchases, webhooks, CORS/cookies/headers, mobile local storage (Keychain/Keystore), deep links, WebViews/JS bridges, Firebase/Supabase rules, CI workflows, Dockerfiles, LLM tool calls, or sign-up/consent forms, analytics/ad SDKs, marketing messages, account deletion and other personal-data flows. Use proactively during implementation so new code does not introduce vulnerabilities; not for auditing existing code (use the audit skill).
---

# Secure coding guardrails

Apply these while you write code (Claude Code or Codex; references are under the plugin root, see
`references/hosts.md`). If a requirement forces you to break one, say so explicitly to the user and
contain it. Details and framework snippets: `${CLAUDE_PLUGIN_ROOT}/references/` (web, api-backend, mobile,
infra-supply-chain, llm-agents, hardening-baselines).

**Access control**
- Every handler authenticates, then authorizes *the specific object*: scope queries by the caller
  (`WHERE id=? AND owner_id=?`); return 404 for others' objects. New routes are protected by default.
- Roles/identity come only from the verified session/token on the server — never from body, query, headers or
  client storage. Accept only an explicit allowlist of writable fields (no `create(req.body)`).
- Prices, totals, entitlements, quotas are computed server-side.

**Injection & parsing**
- SQL/NoSQL: placeholders with values passed separately; identifiers from an allowlist. Coerce NoSQL filter values
  to primitives.
- No shell: `execFile`/`subprocess.run([...])` with an argument list; `--` before user-provided arguments.
- No `eval`/`new Function`/templates compiled from input; no `pickle`/`yaml.load`/`ObjectInputStream`/`unserialize`
  on untrusted data (use JSON / `yaml.safe_load`).
- XML: disable DTDs/external entities (defusedxml in Python).
- Paths: never join user input into paths — map IDs to files, or resolve + verify the prefix. Store uploads under
  random names, validate type by content, cap size.
- Outbound requests to user-supplied URLs: allowlist, or resolve and block private/loopback/link-local/metadata IPs,
  no redirects.
- Redirect targets: relative paths only (`/x`, not `//x` or `/\x`) or an allowlist.
- HTML: rely on framework escaping; no `innerHTML`/`dangerouslySetInnerHTML`/`v-html`/`|safe` with user data unless
  sanitized with DOMPurify/bleach; allow only `http(s):` URLs in links.

**Auth, sessions, crypto**
- Passwords: argon2id (or bcrypt/scrypt) via a maintained library. Never MD5/SHA*.
- Tokens, reset codes, session IDs, API keys: CSPRNG (`crypto.randomBytes`, `secrets.token_urlsafe`, `SecureRandom`,
  `SecRandomCopyBytes`), ≥128 bits, expiring, single-use where applicable, stored hashed.
- JWT: `verify` (never `decode`) with explicit `algorithms`, check `exp`/`aud`/`iss`; secret from the environment,
  ≥256 bits.
- Cookies: `HttpOnly; Secure; SameSite=Lax`. CSRF protection for cookie-authenticated state changes.
- Login/OTP/reset: generic errors, rate limits, attempt caps.
- Crypto: AES-GCM/ChaCha20-Poly1305/CryptoKit/Tink; never ECB, static IVs or home-made schemes. Constant-time
  comparison for MACs/signatures (`timingSafeEqual`, `hmac.compare_digest`). Never disable TLS verification.
- Webhooks: verify the provider signature over the raw body; fail closed when the secret is missing.

**Secrets & config**
- No secrets in code, config committed to git, Dockerfiles, CI logs, app bundles (`Info.plist`, `BuildConfig`,
  JS bundles, `NEXT_PUBLIC_*`), or logs. Read from env/secret manager and fail at startup if missing; add the name to
  `.env.example`.
- Production: debug off, generic error responses, explicit CORS allowlist, security headers, body/upload limits.

**Mobile**
- Secrets/tokens in Keychain (`WhenUnlockedThisDeviceOnly`) / Android Keystore-backed encryption — never
  UserDefaults, SharedPreferences, AsyncStorage, files in Documents. Files with Data Protection `.complete`.
- No `NSAllowsArbitraryLoads`, no cleartext, no custom trust-all `URLSessionDelegate`/`TrustManager`/
  `onReceivedSslError → proceed()`.
- Deep links and exported components are attacker input: validate, confirm state-changing actions with the user,
  never load their URLs into a privileged WebView. Android components `exported="false"` unless required.
- WebView JS bridges: minimal API, origin allowlist, never return tokens. Biometrics bound to Keychain/Keystore keys,
  not a Bool.
- Client checks (premium, roles, jailbreak) are UX, not security — the server decides. No third-party secret keys in
  the app; proxy through your backend.

**BaaS / infra / CI**
- Firebase rules and Supabase RLS deny by default with per-user ownership checks; `service_role`/Admin SDK keys never
  leave the server.
- GitHub Actions: `permissions: contents: read`, actions pinned by SHA, never run PR head code under
  `pull_request_target`, pass `${{ github.event.* }}` text through `env:`.
- Containers run as non-root from pinned images; no secrets in `ENV`/`ARG`.
- Dependencies: pinned via a committed lockfile; prefer maintained, widely used packages.

**Privacy & consent** (details and provisions: `references/legal.md`)
- Sign-up: show what is collected and why, link the privacy policy; required and optional consents are separate
  controls, optional ones start unchecked, and sign-up works without them. Never collect Korean resident
  registration numbers (주민등록번호) or other identifiers you have no specific legal basis for.
- Store consents as records (purpose, granted, version, timestamp) and offer withdrawal as easy as granting.
- Load non-essential analytics/ads only after consent (EU); don't send emails/phone numbers to analytics SDKs.
- Every account-creating app has a real in-app account deletion path. Marketing messages carry sender and an
  opt-out; iOS: purpose strings, privacy manifest, ATT before IDFA.

**LLM features**
- Model output is untrusted: escape/parameterize it at every sink; tools are least-privilege and scoped to the end
  user; irreversible actions need confirmation; per-user rate and cost limits; provider keys stay server-side.
