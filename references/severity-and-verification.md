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

## 1b. Evidence model: how a finding is known (separate from what it is and from its fix status)

`kind` says what a finding is, `status` tracks the fix, and two optional fields say how it is known:

| `evidence_type` | What was read | Gate |
|---|---|---|
| `source_trace` (default) | Executable code: source → path → sink → guards | `evidence.source` and `evidence.sink` required (unchanged) |
| `effective_config` | The setting that is in force in production (resolved manifest, deploy/infra config, headers, storage ACL) | `evidence.observed` (file:line of the setting) |
| `contract` | A spec or declaration (OpenAPI, route table, model schema, policy file) without the implementation | `evidence.observed`; cannot be `confirmed_code` |
| `observed_record` | Records of what happened (logs, consent/event exports, data registers) — field names only, never values | `evidence.observed` |
| `cross_artifact` | Two sources that disagree (a notice vs collected fields; a deletion promise vs the worker) | `evidence.observed`, both sides cited |

`evidence_status`: `confirmed_code`, `confirmed_configuration`, `confirmed_record`, or `needs_runtime` (the evidence
shows the weakness may exist but exploitation depends on code or runtime behaviour not in the snapshot).
`needs_runtime` findings are reported in their own section with a *potential* severity, are not release blockers and
are uploaded to SARIF as notes. Rejected leads are not findings: record them in `coverage.control_reviews`.

Rules that keep this honest:
- A setting that is explicit and in force (`publicRead: true` on a bucket named for customer documents, release
  `debuggable=true`, `minLength: 6`, `rotation: false`) is evidence of a **configuration weakness**: report it as
  `effective_config` + `confirmed_configuration`, at the severity its realistic exploitation supports — do not leave
  it among unreported candidates because no source→sink trace exists.
- A declaration of intent is not behaviour: `"query": "string concatenation"` in a contract, or `rawHtml: true` with no
  renderer in the snapshot, is `contract` + `needs_runtime` until the code is read. Never claim exploitation that was
  not traced.
- QA, local and example configuration (`environment: non-production` on scanner leads) is not production: the
  effective production build/config wins; when they conflict, cite both and say which ships.
- One root cause with several independent controls (a payment callback without signature and without idempotency;
  a token stored insecurely and also logged): one finding with `checks: [{control, verdict, severity, evidence}]`
  per control, and `related` for findings that share a root cause — no duplicate counting, no lost control.

`verification_mode` records who refuted a critical/high finding: `independent_agent` (a separate verifier agent),
`same_model_refutation` (the same model re-checked its own claim — on hosts without subagents), or `unavailable`.
Anything but `independent_agent` makes `render` title the report a **draft** and upload those results to SARIF as
warnings. Never write an independent-sounding `verification` for a self-check.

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
- Same evidence, different premises: the rating follows the premise you can show. A token in browser storage is
  medium by default (needs an XSS or a shared device) and high only with a reachable XSS in the same origin or a
  long-lived token with privileged scope; an admin route reachable by a customer role is high, critical when sign-up
  is open and the admin functions move money or expose all users. Write the premise in the scenario.
- Configuration-only evidence: rate the exploitation the setting enables in this deployment. Obsolete TLS or missing
  HSTS needs a network position (medium/low); a publicly readable bucket of customer documents needs nothing (high);
  a release build with `debuggable=true` needs device or ADB access (medium, see precedents); weak password length
  matters most without rate limits or MFA (medium, low with both). Long token lifetimes and missing rotation or
  revocation widen the window of a stolen token: medium when tokens are bearer and long-lived, low otherwise.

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
