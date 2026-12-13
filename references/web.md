# Web application checklist

Format per item: **Look for** (where/grep) → **Vulnerable when** → **Safe when** → **Fix**. Walk every section that
applies to the stack; mark N/A explicitly in coverage rather than skipping silently.

## W1. Access control (A01, API1/API3/API5) — check first, it is the #1 real-world bug class

Build the **authorization matrix**: every route/handler/resolver/server action × (authn required? · object-level check? ·
function/role check? · tenant scoping?). Sources: `bulwark.py inventory` routes, router files, framework conventions
(Next.js `app/**/route.ts`, `pages/api`, server actions `"use server"`, tRPC procedures, GraphQL resolvers, Django
urls, Rails routes, Spring controllers).

- **IDOR / BOLA**: handler loads by an ID from the request (`params.id`, `?userId=`, body) without constraining to the
  caller (`WHERE id=? AND owner_id=?`, `findFirst({where:{id, userId}})`, policy check). Also check update/delete
  variants separately — read is often checked, delete forgotten.
  Fix: scope the query by the authenticated principal; centralize in a policy/repository helper; return 404 not 403
  to avoid ID probing.
- **BFLA**: admin/staff endpoints protected only by UI, by a client header/cookie flag, by `req.body.role`, by
  unverified JWT claims, or by route naming (`/internal`). Fix: server-side role check from the verified session;
  deny-by-default router group for admin.
- **Mass assignment / BOPLA**: `Model.create(req.body)`, `update(req.body)`, `**request.json`, `Object.assign(user, body)`,
  Rails `permit!`, Django `fields='__all__'`, dynamic column lists from body keys. Check for `role`, `isAdmin`,
  `ownerId`, `balance`, `emailVerified`, `tenantId`. Fix: explicit allowlist DTO/schema (zod/joi/pydantic/serializer
  fields).
- **Excessive data exposure**: responses serialize whole rows (password hashes, tokens, other users' emails, internal
  flags). Fix: explicit response shapes.
- **Multi-tenant leaks**: queries missing `tenant_id`; caches keyed without tenant; search indexes shared.
- **Missing authn**: routes registered before the auth middleware, `router.use(auth)` placed after some routes,
  public-by-mistake Next.js route handlers/server actions (server actions are public POST endpoints!), GraphQL
  introspection + unauthenticated mutations, WebSocket handlers that never check the session.
- **Auth middleware that fails open**: `catch { next() }`, `if (token) verify(...)` with no else, `jwt.decode`
  instead of `verify`, accepting `alg: none`/HS256 with a public key, not checking `exp`/`aud`/`iss`.
- **Path-based bypasses**: auth applied to `/api/admin` but not `/api/admin/` or `/API/admin` (case/trailing-slash
  normalization), method-specific guards (`GET` protected, `POST` not), `X-Original-URL`/`X-Forwarded-*` trust.

## W2. Injection (A05)

- **SQL**: string-built SQL in any form (template literal, `+`, f-string, `%`, `.format`, Kotlin `$x`, Swift `\()`),
  ORM raw APIs (`$queryRawUnsafe`, `sequelize.query`, `knex.raw`, `.extra()`, `text(f"")`), dynamic identifiers
  (ORDER BY column, table names, column lists from request keys). Safe: placeholders (`?`, `$1`, `:name`) *and* the
  value passed separately; identifiers from a hard-coded allowlist. Fix: bind parameters; allowlist identifiers.
- **NoSQL**: request objects passed as query filters (`{email: req.body.email}` where body is JSON → `{"$ne":null}`),
  `$where`, `$regex` from input. Fix: coerce to string/number, schema validation, `mongo-sanitize`, `sanitizeFilter`.
- **OS command**: `exec`, `execSync`, `spawn(shell:true)`, `os.system`, `subprocess(shell=True)`, `Runtime.exec(String)`,
  backticks, `ProcessBuilder("sh","-c",...)`. Fix: argument arrays without a shell (`execFile`, `subprocess.run([..])`),
  allowlist values, `--` before user args to stop option injection (`git`, `tar`, `curl` arguments).
- **Code / template**: `eval`, `new Function`, `vm`, `render_template_string(user)`, `Jinja2 Template(user)`,
  `ejs.render(user)`, `_.template(user)`, Spring SpEL/OGNL with input, `ScriptEngine`. Fix: never compile templates
  from input; pass data as variables.
- **Deserialization (A08)**: `pickle/dill/marshal/shelve`, `yaml.load` without SafeLoader, `torch.load` without
  `weights_only=True`, Java `ObjectInputStream`/`XMLDecoder`/Jackson default typing, .NET `BinaryFormatter`/
  `TypeNameHandling`, PHP `unserialize`, Ruby `Marshal.load`, `node-serialize`. Signed cookies that contain pickles
  are only as safe as the signing key (check it's not hard-coded).
- **XXE**: lxml `resolve_entities=True`, Java parser factories without `disallow-doctype-decl`, PHP `LIBXML_NOENT`,
  .NET `DtdProcessing.Parse`, SVG/DOCX/XLSX uploads parsed server-side. Fix: defusedxml; disable DTDs.
- **Other**: LDAP filters, XPath, header injection/CRLF (`res.setHeader(x, userInput)` with `\r\n` on old stacks),
  email header injection, CSV/formula injection in exports (`=HYPERLINK(...)`) — medium when exports go to staff.

## W3. Cross-site scripting (A05)

- **Server templates**: unescaped output `<%- %>`, `{{{ }}}`, `|safe`, `mark_safe`, `Markup`, `raw`, `html_safe`,
  `@Html.Raw`, `th:utext`, `!{}` (Pug); autoescape disabled; building HTML strings in handlers (`res.send('<p>'+q)`).
- **DOM**: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, jQuery `.html()/.append()` with strings,
  `location`/`hash`/`postMessage` data into sinks, `href={userUrl}` allowing `javascript:`, `<iframe srcdoc>`.
- **Frameworks**: React/Vue/Angular/Svelte escape by default; only escape hatches count (`dangerouslySetInnerHTML`,
  `v-html`, `bypassSecurityTrust*`, `{@html}`) and URL attributes (`javascript:` in `href`/`src`).
- **Stored vs self**: who can view the content? If only the author sees it, it's self-XSS (low). If other users or
  admins see it, stored XSS (high; admin panels make it worse).
- Fix: contextual output encoding (framework default), sanitize HTML with DOMPurify / bleach (allowlist), validate
  URL schemes (`https:` only), CSP with nonces as defense in depth (see hardening baselines).

## W4. Authentication (A07)

- **Password storage**: argon2id (m≥19 MiB, t≥2) or scrypt or bcrypt (cost≥10); never MD5/SHA*/unsalted. Pepper
  optional. Compare with the library's verify function.
- **Login**: generic error messages (no user enumeration through message, status code or timing), rate limit +
  progressive delay/lockout per account and per IP, MFA available for admins, credential-stuffing defenses.
- **Password reset**: token from CSPRNG (≥128 bits), single-use, short expiry (≤1h), stored hashed, invalidates
  sessions; reset link host must not come from the `Host` header (host header poisoning).
- **OTP / magic links**: rate limit verification attempts; 6-digit codes need attempt caps; bind to the session that
  requested them.
- **Sessions**: regenerate session ID on login; invalidate on logout/password change server-side; idle + absolute
  timeouts; cookies `HttpOnly; Secure; SameSite=Lax` (or Strict); `__Host-` prefix when possible.
- **JWT**: `verify` with explicit `algorithms`, check `exp`/`nbf`/`aud`/`iss`; secret ≥256 bits from a secret
  store; short-lived access tokens + rotating refresh tokens with revocation; don't put secrets/PII in claims;
  never trust `decode()` output; `kid`/`jku` headers must not select arbitrary keys.
- **OAuth/OIDC**: `state` and PKCE; exact `redirect_uri` matching; validate ID token signature, `aud`, `nonce`;
  don't use implicit flow; account linking by verified email only.
- **Remember-me / API keys**: random, hashed at rest, scoped, revocable, prefix-identifiable.

## W5. Session & browser-side protections

- **CSRF**: cookie-authenticated state-changing endpoints need a CSRF token or strict SameSite + Origin check.
  Bearer-token APIs are not CSRF-prone. Check JSON endpoints accept `text/plain` (simple request) → still CSRF-able.
- **CORS**: `Access-Control-Allow-Origin` reflecting `Origin` or `*` together with `Allow-Credentials: true` lets any
  site read authenticated responses (high). Regex/`endsWith` origin checks (`evil-example.com`). `null` origin allowed.
- **Clickjacking**: `frame-ancestors`/`X-Frame-Options` on pages with state-changing UI.
- **postMessage**: listeners must check `event.origin`; senders must specify target origin.
- **Open redirect**: `redirect(req.query.next)`; validate as a relative path (`/` but not `//` or `/\`), or allowlist.
  Higher severity inside OAuth/SSO flows (token leakage).

## W6. SSRF (A01:2025)

Server fetches a URL influenced by the user: link previews, webhooks, image/PDF import, OAuth/OIDC discovery,
XML/SVG external refs, PDF renderers (wkhtmltopdf/Chrome) loading user HTML.
Vulnerable when host/scheme is user-controlled and not allowlisted. Bypasses to consider: redirects, DNS rebinding,
`0.0.0.0`, `[::]`, decimal/octal IPs, `localhost.` , IPv6-mapped IPv4, `file://`/`gopher://`, cloud metadata
`169.254.169.254` / `fd00:ec2::254` / `metadata.google.internal`.
Fix: allowlist destinations; otherwise resolve → block private, loopback, link-local, metadata ranges → connect to the
resolved IP; disable redirects or re-validate each hop; separate egress proxy; IMDSv2 on AWS.

## W7. Files

- **Path traversal**: user input into file paths (`sendFile`, `open`, `path.join`, `os.path.join` — note
  `os.path.join(base, "/etc/passwd")` discards base), zip extraction (zip slip), archive symlinks.
  Fix: map IDs to files, or `realpath` and check prefix with a trailing separator; reject absolute paths and `..`.
- **Uploads**: client filename used for storage; extension/MIME trusted; files served from the app origin
  (stored XSS via HTML/SVG); executable dirs; no size limit; image libraries with known parsing bugs.
  Fix: random server-side names, content sniffing + allowlist, size limits, store in object storage, serve with
  `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff` from a separate domain.
- **Downloads/exports**: authorization on each file; signed URLs short-lived.

## W8. Business logic & race conditions (A06, API6)

- Prices, totals, discounts, roles, quotas taken from the client; negative/overflowing quantities; currency rounding.
- Multi-step flows that can be skipped or replayed (pay → confirm, verify-email → reset).
- Check-then-act without a transaction/lock: coupon single use, balance transfer, inventory, invite acceptance,
  rate limits implemented as read-then-write. Fix: atomic updates (`UPDATE ... WHERE balance >= ?`), unique
  constraints, idempotency keys, `SELECT ... FOR UPDATE`.
- Automation abuse of sensitive flows (sign-up, purchase, voting): rate limits, CAPTCHA/attestation.

## W9. Misconfiguration (A02) & error handling (A10)

- Debug modes (`DEBUG=True`, Werkzeug debugger, Laravel `APP_DEBUG`, Spring Boot actuator exposed, Express
  default error handler in production, GraphQL introspection/playground in prod).
- Errors returning stack traces, SQL errors, internal paths; exceptions that skip cleanup or fail open.
- Default credentials, sample apps, admin panels on the public internet, directory listing, `.git/` served,
  source maps public (low unless they contain secrets).
- Security headers missing (see hardening baselines): CSP, HSTS, X-Content-Type-Options, frame-ancestors,
  Referrer-Policy, Permissions-Policy, COOP/CORP where relevant.
- Request limits: body size, JSON depth, upload size, pagination caps, timeouts, GraphQL depth/complexity.

## W10. Cryptography & data protection (A04)

- TLS everywhere; HSTS; no `verify=False`/`rejectUnauthorized:false`.
- AEAD (AES-GCM, ChaCha20-Poly1305) with unique nonces; no ECB/CBC-without-MAC; keys from KMS/secret manager, never
  derived from passwords without a KDF.
- Randomness from CSPRNG for tokens, IDs that grant access, nonces, salts.
- HMAC/signature comparison in constant time; webhook signatures verified over the raw body with the provider's
  scheme (Stripe/GitHub/Slack), plus timestamp tolerance against replay.
- PII/PHI/payment data: minimize, encrypt at rest (field-level for highly sensitive), mask in logs/UI, retention.

## W11. Logging & monitoring (A09)

- Security events logged: login success/failure, MFA changes, password reset, permission changes, admin actions,
  authz denials, webhook signature failures.
- No secrets/tokens/passwords/full card numbers in logs; log injection neutralized (newlines) where logs are parsed.
- Alerts for brute force, unusual admin activity; logs retained and access-controlled.

## W12. Framework-specific quick checks

- **Express**: `helmet()`, `express.json({limit})`, `app.disable('x-powered-by')`, `trust proxy` set correctly
  (affects rate-limit IPs and `req.secure`), static dir not the project root, error handler hides details in prod.
- **Next.js**: server actions and route handlers do their own authz; middleware matcher covers all protected paths
  (middleware alone is not authorization); no secrets in `NEXT_PUBLIC_*`; `images.remotePatterns` restrictive
  (SSRF via image optimizer); `dangerouslySetInnerHTML` review.
- **Django**: `DEBUG=False`, `ALLOWED_HOSTS`, `SECURE_*` settings, `CsrfViewMiddleware` on, no `csrf_exempt` on
  cookie-auth views, `raw()`/`extra()` review, DRF `permission_classes` default not `AllowAny`.
- **Flask**: `SECRET_KEY` from env, `debug=False`, Flask-WTF CSRF, `send_from_directory` (not `send_file` with input),
  `SESSION_COOKIE_SECURE/HTTPONLY/SAMESITE`.
- **FastAPI**: dependencies for auth on every router; response models to avoid over-exposure; CORS config.
- **Spring**: `SecurityFilterChain` deny by default, method security on services, actuator endpoints restricted,
  CSRF kept for browser sessions, Jackson default typing off.
- **Rails**: strong parameters, `protect_from_forgery`, `html_safe`/`raw` review, `find` scoped through
  `current_user.things`, secrets via credentials.
- **Laravel**: `$fillable` vs `$guarded = []`, `APP_DEBUG=false`, policies/gates on controllers, `{!! !!}` review.
- **GraphQL**: per-field/resolver authz, depth/complexity limits, introspection off in prod, batching limits
  (brute force via aliases).
- **WebSockets**: authenticate on connect, authorize every message/channel subscription, validate Origin.
