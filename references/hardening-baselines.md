# Hardening baselines (copy-ready)

Each item has a **risk of breaking things**: 🟢 safe to apply directly · 🟡 apply, then verify the app still works ·
🔴 propose only (needs product/ops decision or staged rollout). Adapt to the project's existing style and libraries.

## H1. HTTP security headers (web)

| Header | Value | Risk |
|---|---|---|
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains` (add `preload` only after confirming every subdomain is HTTPS) | 🟡 |
| `Content-Security-Policy` | start as `Content-Security-Policy-Report-Only`: `default-src 'self'; script-src 'self' 'nonce-<per-request>'; style-src 'self'; img-src 'self' data: https:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests` | 🔴 enforce after report-only is clean |
| `X-Content-Type-Options` | `nosniff` | 🟢 |
| `X-Frame-Options` | `DENY` (or CSP `frame-ancestors`) | 🟡 if the app is embedded anywhere |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | 🟢 |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=()` (allow what you use) | 🟡 |
| `Cross-Origin-Opener-Policy` | `same-origin` | 🟡 (breaks OAuth popups unless `same-origin-allow-popups`) |
| `Cache-Control` | `no-store` on authenticated/API responses | 🟢 |
| remove `X-Powered-By` / server banners | | 🟢 |

**Express**
```js
const helmet = require('helmet');
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: { reportOnly: true, directives: { defaultSrc: ["'self'"], objectSrc: ["'none'"], baseUri: ["'none'"], frameAncestors: ["'none'"] } } }));
app.use(express.json({ limit: '100kb' }));
app.set('trust proxy', 1); // only if behind exactly one reverse proxy — affects req.ip and req.secure
```
**Next.js** (`next.config.js`)
```js
async headers() { return [{ source: '/(.*)', headers: [
  { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
]}]; }
```
**Django** (`settings.py`, production)
```python
DEBUG = False
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 63072000; SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_CONTENT_TYPE_NOSNIFF = True; SECURE_REFERRER_POLICY = "strict-origin-when-cross-origin"
SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = True; SESSION_COOKIE_HTTPONLY = True
X_FRAME_OPTIONS = "DENY"; SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")  # only behind a proxy that sets it
```
**Flask**
```python
app.config.update(SECRET_KEY=os.environ["SECRET_KEY"], SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
@app.after_request
def security_headers(r):
    r.headers.setdefault("X-Content-Type-Options", "nosniff"); r.headers.setdefault("X-Frame-Options", "DENY")
    r.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin"); return r
```
**nginx**
```nginx
server_tokens off;
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
add_header X-Content-Type-Options nosniff always;
add_header Referrer-Policy strict-origin-when-cross-origin always;
location ~ /\.(?!well-known) { deny all; }
client_max_body_size 10m;
ssl_protocols TLSv1.2 TLSv1.3;
```

## H2. Cookies & sessions 🟡
`Set-Cookie: __Host-session=<id>; Path=/; Secure; HttpOnly; SameSite=Lax` · rotate session ID on login · server-side
invalidation on logout/password change · idle timeout (e.g. 30 min for sensitive apps) + absolute timeout.

## H3. Abuse controls 🟡
- Rate limits: login/OTP/reset per account+IP (e.g. 5/min with exponential backoff), signup per IP, expensive endpoints
  (LLM, SMS, email, exports) per user. Express `express-rate-limit`; Flask-Limiter; Django `django-ratelimit`;
  edge (Cloudflare/NGINX `limit_req`).
- Body/upload size limits, pagination maximums, request timeouts, GraphQL depth/complexity limits.

## H4. CORS 🔴
Explicit allowlist of origins; `credentials: true` only with an exact allowlist; never reflect `Origin`; no `null`.
```js
const allowed = new Set(['https://app.example.com']);
app.use(cors({ origin: (o, cb) => cb(null, !o || allowed.has(o)), credentials: true }));
```

## H5. Error handling & logging 🟢
Generic error responses in production (log the detail server-side with a correlation ID); structured security event
logging; redact `authorization`, `cookie`, `password`, `token` fields in log serializers.

## H6. Secrets hygiene 🟢
`.gitignore`: `.env`, `.env.*`, `!.env.example`, `*.pem`, `*.p12`, `*.keystore`, `*.jks`, `local.properties`,
`*.tfstate*`, `GoogleService-Info.plist`/`google-services.json` only if they contain non-public keys.
Pre-commit secret scanning (gitleaks):
```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.21.2
    hooks: [{ id: gitleaks }]
```

## H7. CI/CD (GitHub Actions) 🟢/🟡
```yaml
permissions:
  contents: read          # top level; grant more per job only where needed
```
Pin third-party actions to full SHAs (`uses: owner/action@<40-hex> # vX.Y.Z`); `.github/dependabot.yml`:
```yaml
version: 2
updates:
  - { package-ecosystem: "github-actions", directory: "/", schedule: { interval: "weekly" } }
  - { package-ecosystem: "npm", directory: "/", schedule: { interval: "weekly" } }
```

## H8. Containers 🟡
```dockerfile
FROM node:20.18-slim@sha256:<digest> AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
FROM gcr.io/distroless/nodejs20-debian12@sha256:<digest>
WORKDIR /app
COPY --from=build /app /app
USER nonroot
CMD ["server.js"]
```
Plus `.dockerignore` with `.git`, `.env*`, `node_modules`, keys.

## H9. iOS 🟢/🟡
- Remove `NSAllowsArbitraryLoads`; keep only narrowly scoped `NSExceptionDomains` with justification. 🟡
- Keychain helper (replace UserDefaults for secrets) 🟡:
```swift
enum Keychain {
    static func set(_ value: Data, for key: String) throws {
        let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: key]
        SecItemDelete(base as CFDictionary)
        var add = base
        add[kSecValueData as String] = value
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
    }
    static func get(_ key: String) -> Data? {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: key,
                                kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var out: AnyObject?
        return SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess ? out as? Data : nil
    }
}
```
- Files: `.completeFileProtection` on writes; Data Protection entitlement `NSFileProtectionComplete`. 🟡
- Privacy screen: blur/cover in `sceneWillResignActive`; `isSecureTextEntry` on secret fields. 🟢
- Biometric-bound secrets: `SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil)`. 🟡
- `PrivacyInfo.xcprivacy` present and accurate. 🟢
- Release builds: no `print` of sensitive values (`os_log` with `%{private}@`). 🟢

## H10. Android 🟢/🟡
```xml
<application
    android:allowBackup="false"
    android:dataExtractionRules="@xml/data_extraction_rules"
    android:fullBackupContent="false"
    android:usesCleartextTraffic="false"
    android:networkSecurityConfig="@xml/network_security_config">
```
`res/xml/network_security_config.xml`:
```xml
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors><certificates src="system" /></trust-anchors>
    </base-config>
    <debug-overrides>
        <trust-anchors><certificates src="user" /></trust-anchors>
    </debug-overrides>
</network-security-config>
```
- Every component `android:exported="false"` unless it must be public; public ones validate input or require a
  `signature` permission. 🟡
- Release: `minifyEnabled true` + `shrinkResources true`; strip logs with R8 `-assumenosideeffects class android.util.Log { *; }`. 🟡
- `FLAG_SECURE` on screens showing secrets/health/finance data. 🟢
- Tokens via Keystore-backed encryption (Tink `AndroidKeysetManager` + AEAD) instead of plain SharedPreferences. 🟡
- WebView: `allowFileAccess=false`, no JS bridge unless needed, origin allowlist in `shouldOverrideUrlLoading`. 🟡

## H11. Firebase rules baseline 🔴 (rules changes can lock users out — test with the emulator)
```
rules_version = '2';
service cloud.firestore {
  match /databases/{db}/documents {
    match /{document=**} { allow read, write: if false; }   // deny by default
    match /users/{uid} {
      allow read, update, delete: if request.auth != null && request.auth.uid == uid;
      allow create: if request.auth != null && request.auth.uid == uid
                    && request.resource.data.keys().hasOnly(['name', 'avatar', 'createdAt']);
    }
  }
}
```

## H12. Supabase RLS baseline 🔴 (test with the anon key and two users)
```sql
alter table public.items enable row level security;
create policy "items: owner can read"   on public.items for select using (auth.uid() = user_id);
create policy "items: owner can insert" on public.items for insert with check (auth.uid() = user_id);
create policy "items: owner can update" on public.items for update using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "items: owner can delete" on public.items for delete using (auth.uid() = user_id);
```
