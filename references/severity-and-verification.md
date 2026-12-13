# Verification standard and severity rubric

## 1. What counts as a finding

Two security kinds, never mixed (a third kind, **legal**, has its own standard and rubric in legal.md §2-3 and is
reported separately):

- **vulnerability** — an attacker can do something they should not be able to, and you can point at the code.
  Requires a complete, cited chain:
  1. **Source**: where attacker-controlled data/requests enter (`file:line`), and *who* the attacker is
     (anonymous internet user, any registered user, another tenant, another app on the device, a malicious web page,
     a PR author, someone on the same Wi-Fi).
  2. **Path**: the hops from source to sink (each `file:line`, across files — grep callers, don't assume).
  3. **Sink**: the dangerous operation (`file:line`, quoted).
  4. **Guards**: what you searched for that would stop it (middleware, validation, framework default, rules,
     type coercion, escaping) and why it is absent or ineffective. Cite the line of an ineffective guard.
  5. **Reachability**: the route/component is registered, exported or otherwise invocable in a default build.
- **hardening** — a missing defense-in-depth control or an unsafe default that is not, by itself, a demonstrated
  attack path (no CSP, no rate limit, container as root, allowBackup, no lockfile). Report them in their own section so
  they never dilute real vulnerabilities.

A scanner candidate is neither: it is a lead. Confirm or reject each one.

## 2. Refutation pass (mandatory for every critical/high, recommended for all)

Try to kill the finding before you report it. Default to rejecting when you cannot complete the chain.

- **Reachability**: is the source really attacker-controlled? Is the code dead (no caller, not registered, behind a
  feature flag that's off)? Is it test/example code?
- **Defenses**: framework auto-escaping, ORM binding, `express.json()` type limits, Firestore rules, RLS, CSP,
  SameSite=Lax default, Android 12 `exported` defaults, iOS ATS, Keychain ACLs. *Read* the defense — a comment
  saying "sanitized" is not a defense; "the framework probably escapes" is not a defense.
- **Impact**: what does the attacker actually gain beyond what their position already allows? None → reject.

Never invent a mitigation to dismiss a finding, and never invent an execution you didn't perform. If something can
only be settled by running the code, say so and lower confidence.

## 3. Severity (exploitability × impact, CVSS v4-style qualitative)

| Severity | Rule of thumb | Examples |
|---|---|---|
| **critical** | Severe impact (RCE, full auth bypass, mass data read/write, money movement) with **nothing in the way**: remote, unauthenticated (or self-registration), no victim interaction, default config. | Unauth SQLi/command injection/SSTI/deserialization RCE; admin via client header; service-role key in app; Firebase/Supabase table world-writable; live payment key committed; pwn-request CI. |
| **high** | Severe impact behind **one real hurdle** (needs an ordinary account, a victim click, a non-default but common deployment, MITM position), or bounded-but-serious impact with nothing in the way. | IDOR on PII; stored XSS; SSRF to internal network; auth'd command injection with open signup (consider critical); TLS validation disabled; deep link that moves money without confirmation; JWT signature not verified on some routes. |
| **medium** | Real vulnerability with bounded impact, or serious impact behind several conditions. | Reflected/DOM XSS needing a crafted link; open redirect used in auth flows; user enumeration; CSRF on non-critical state; tokens in plaintext local storage; verbose errors with internals; missing rate limit on login/OTP (when there is no lockout). |
| **low** | Limited impact and demanding conditions (physical access, rooted device, high privileges, self-only). | Self-XSS; logs containing tokens on device; clipboard exposure; weak hash on non-security checksum used near security code. |
| **info** | Not a vulnerability; context the reader needs. Hardening entries only. | Public-by-design keys (Firebase web apiKey, Supabase anon key, Stripe publishable key) when rules are strict. |

Adjustments:
- Signup is open → "requires an account" is barely a hurdle; rate as if unauthenticated minus one notch at most.
- Mobile-only data on the user's own device: physical/rooted access is a real hurdle (usually medium/low), **but**
  anything in the app bundle (keys, endpoints, logic) is public to every attacker — treat bundle secrets like
  committed secrets.
- Chains: if two findings combine (open deep link → WebView → JS bridge → token), report the chain at the chain's
  severity and reference the parts.
- Between two tiers, pick the lower unless you can name the attacker, the steps and the gain. Severity is not
  confidence — use `confidence` (high/medium/low) for uncertainty.

## 4. Precedents (decisions already made — apply consistently)

Report as **vulnerability**:
- Logging secrets/tokens/passwords; secrets in any file shipped to clients (JS bundle, APK/IPA, Info.plist, BuildConfig).
- Unauthenticated, trivially triggerable resource exhaustion on expensive operations (unbounded upload, ReDoS in
  an auth path, LLM endpoint without limits that bills you) — as medium unless it takes the service down cheaply.
- Missing rate limiting/lockout on login, OTP, password reset, or coupon redemption (enables brute force) — medium,
  high for short numeric OTP/reset codes.
- Business-logic flaws: client-set price/quantity/role, negative quantities, replayable redemptions, check-then-act
  races on balances (TOCTOU) — rate by money/data at stake.
- Missing server-side authorization even when the UI hides the feature.

- Hard-coded secrets: rate by what the credential would grant **if live**. You cannot validate a key offline, so
  never downgrade because it "looks fake/test" — only obvious placeholders (`EXAMPLE`, `xxx`, `changeme`, `<…>`,
  `${…}`) or provider test-mode prefixes (`sk_test_`) lower the rating. Say in the finding that validity is unverified.
  Server-power keys in a client bundle (Supabase `service_role`, Firebase Admin, payment secret keys, cloud
  credentials) are critical; spend-only API keys (LLM, maps, SMS) are high.
- `android:debuggable="true"` / `get-task-allow` in a shipped build: medium (needs USB/adb, but defeats the sandbox and
  every client-side check); low only when it's clearly confined to a debug build type.

Do **not** report (or report as hardening at most):
- XSS in React/Vue/Angular/SwiftUI output unless an escape hatch is used (`dangerouslySetInnerHTML`, `v-html`,
  `bypassSecurityTrust*`, `innerHTML`).
- Missing auth checks in *client-side* code — the server is what matters (but check the server!).
- SSRF that controls only the path, not host/scheme.
- Environment variables / CLI flags as attacker input (they're operator-controlled) — unless the app sets them from
  requests.
- UUIDv4 / 128-bit random IDs being "guessable".
- Outdated dependencies *without* a matched advisory affecting a used code path → hardening (dependency hygiene).
- Test files, fixtures and examples — unless they ship to production or contain real credentials.
- Public-by-design identifiers (Firebase web apiKey, Supabase anon key, Google Maps key with restrictions,
  Stripe publishable key, OAuth client IDs). Report the *rules/restrictions* behind them instead.
- Theoretical timing attacks on non-secret comparisons; memory-safety issues in memory-safe languages.

## 5. Confidence

- **high** — complete chain traced and cited; you would bet on a working PoC.
- **medium** — chain traced, but one element depends on configuration/runtime you couldn't see.
- **low** — plausible, important to look at; say exactly what is unverified. Prefer not to report low-confidence
  critical/high — downgrade or put the open question in the finding.
