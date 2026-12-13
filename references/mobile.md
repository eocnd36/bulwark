# Mobile app checklist (OWASP MASVS v2)

Threat model first: the **binary is public** (anyone can download, decompile, hook it with Frida), the **device may
be compromised** (jailbreak/root, malware with accessibility or overlay), **other apps** can call your exported
surfaces, and the **network may be hostile** (public Wi-Fi, user-installed CAs). Everything the backend relies on must
be enforced server-side. Rate mobile findings with this in mind:

- Secrets/keys/logic *in the bundle* → as if committed publicly (critical/high when they grant backend access).
- Data *on the device* → needs physical access, a backup, malware or a jailbreak (usually medium/low) unless another
  app or a web page can reach it through IPC/WebView (then high).
- Exported IPC / deep links / WebView bridges → reachable by any installed app or any web page (high/critical).

## M1. MASVS-STORAGE — data at rest and leakage

**STORAGE-1 (store sensitive data securely)** · **STORAGE-2 (prevent leakage)**

iOS
- Tokens/passwords/keys in `UserDefaults`, `@AppStorage`, plist files, Core Data/SQLite/Realm without encryption,
  `Documents/` (backed up, and exposed if `UIFileSharingEnabled`) → move to **Keychain**.
- Keychain accessibility: `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` for most secrets;
  `AfterFirstUnlockThisDeviceOnly` only for background needs; never `Always*` (deprecated). `ThisDeviceOnly` keeps it
  out of backups/migration. Use `kSecAttrAccessControl` (`.biometryCurrentSet`/`.userPresence`) for high-value items.
- Data Protection: files with `.complete` (or `.completeUnlessOpen`), never `.noFileProtection`; set the entitlement
  `com.apple.developer.default-data-protection = NSFileProtectionComplete` for sensitive apps.
- Leakage: `print`/`NSLog`/`os_log` of secrets (use `os_log` with `%{private}`), `URLCache` caching authenticated
  responses (set `urlCache = nil` or `Cache-Control: no-store`), app-switcher snapshots of sensitive screens
  (overlay in `sceneWillResignActive`), keyboard cache on secret fields (`isSecureTextEntry`, `.textContentType`),
  `UIPasteboard.general` (use `localOnly`/expiration), crash reporters/analytics receiving PII.

Android
- `SharedPreferences`/files/SQLite/Room in plaintext for tokens → Keystore-backed encryption (Tink AEAD with an
  Android Keystore master key; `EncryptedSharedPreferences` is deprecated but still better than plaintext).
- `MODE_WORLD_READABLE/WRITEABLE` (throws on API 24+, still a red flag), external storage (`getExternalStorage*`) for
  sensitive files, `allowBackup="true"` without `dataExtractionRules`/`fullBackupContent` excluding secrets.
- Leakage: `Log.*` in release (strip with R8 `-assumenosideeffects`), screenshots of sensitive screens
  (`FLAG_SECURE`), clipboard, `android:inputType="textPassword"`, WebView caches, crash reports.

Cross-platform
- React Native `AsyncStorage`, Expo `AsyncStorage`, Flutter `shared_preferences`, Capacitor `Preferences` are
  plaintext → `react-native-keychain`, `expo-secure-store`, `flutter_secure_storage`.
- JS bundle (`index.android.bundle`, `main.jsbundle`) and Dart snapshots are readable: no secrets in them.

## M2. MASVS-CRYPTO

**CRYPTO-1 (strong crypto, correctly)** · **CRYPTO-2 (key management)**
- No hard-coded keys/IVs/salts; no ECB; no DES/3DES/RC4; no MD5/SHA-1 for security; AEAD only.
- iOS: CryptoKit (`AES.GCM`, `ChaChaPoly`, `P256`), Secure Enclave keys for signing; `SecRandomCopyBytes`.
- Android: Keystore keys (`setUserAuthenticationRequired`, StrongBox when available), Tink; `SecureRandom`.
- "Encryption" with a key shipped in the app is obfuscation, not protection — flag it when it protects server data.

## M3. MASVS-AUTH

**AUTH-1 (secure auth protocols)** · **AUTH-2 (local auth done right)** · **AUTH-3 (step-up for sensitive ops)**
- Server issues and verifies tokens; app never decides authorization (premium flags, roles, feature unlocks the
  server should enforce).
- OAuth on mobile: system browser (`ASWebAuthenticationSession` / Custom Tabs) + **PKCE**; claimed HTTPS redirect
  (Universal Links / App Links) preferred over custom schemes (hijackable). No client secrets in the app.
- **Local biometrics**: `LAContext.evaluatePolicy` returning a Bool that gates UI is bypassable with a hook (medium).
  Correct: store the secret/refresh token in Keychain with `SecAccessControl(.biometryCurrentSet)` so the Secure
  Enclave releases it only after biometry; Android `BiometricPrompt` with a `CryptoObject` from a Keystore key
  (`setUserAuthenticationRequired(true)`), not the callback alone.
- Step-up (re-auth/biometric/2FA) for money movement, changing email/password, viewing highly sensitive data —
  enforced by the server (fresh auth timestamp/claim).
- Sessions: short-lived access tokens, refresh token rotation, server-side logout, token revocation on password change.

## M4. MASVS-NETWORK

**NETWORK-1 (secure traffic)** · **NETWORK-2 (pinning for own endpoints, when warranted)**
- iOS ATS: no `NSAllowsArbitraryLoads`; exceptions scoped to specific legacy domains with justification;
  no `http://` endpoints in code.
- Custom `URLSessionDelegate` `didReceive challenge`: must call `.performDefaultHandling` or do real evaluation
  (`SecTrustEvaluateWithError` + pin). `completionHandler(.useCredential, URLCredential(trust:))` without evaluation =
  trust-all (high).
- Android: `usesCleartextTraffic="false"` (default since API 28 — check it isn't re-enabled), Network Security Config
  without `cleartextTrafficPermitted="true"`, `<certificates src="user"/>` only inside `<debug-overrides>`; no custom
  `X509TrustManager` with empty `checkServerTrusted`, no `HostnameVerifier { _, _ -> true }`, no
  `onReceivedSslError → handler.proceed()`. Check the trust-all code is actually *used* before rating it high
  (dead code → hardening/low).
- Pinning: for high-value apps (banking, health, wallets) pin SPKI with backups (NSC `<pin-set>` with expiration;
  iOS `NSPinnedDomains` in Info.plist or TrustKit). Always ship a backup pin; have an update plan.
- Flutter `badCertificateCallback => true`, RN `fetch` with custom SSL bypass modules, OkHttp
  `.hostnameVerifier { _, _ -> true }` → same severity as above.

## M5. MASVS-PLATFORM — IPC, WebViews, UI

**PLATFORM-1 (IPC)**
- Android exported components (`exported="true"`, or an `intent-filter` on apps targeting <31 without explicit
  `exported`): what can a caller do with extras/URIs? Data exfiltration (export to attacker email/URI), privileged
  actions, file access via `FileProvider` paths (`<root-path>`, broad `<files-path path=".">`), **ContentProvider**
  SQL injection in `selection`/query params and path traversal in `openFile`. Fix: `exported="false"`, signature-level
  `android:permission`, validate caller (`getCallingPackage`/`Binder.getCallingUid` + signature check), parameterize.
- Intent redirection (launching an Intent received in extras), implicit intents with sensitive data, mutable
  `PendingIntent`s (`FLAG_IMMUTABLE` unless needed), sticky/implicit broadcasts with data, unprotected receivers.
- **Deep links / URL schemes / Universal Links / App Links**: every parameter is attacker input (any web page or app
  can open it). Red flags: state changes without confirmation (transfer, delete, follow, change settings), loading a
  URL param into a WebView, passing tokens/OAuth codes via custom schemes, path/host not validated.
  Fix: treat as untrusted, show a confirmation UI with the real values, require re-auth for sensitive actions,
  allowlist hosts for WebView loads, verified App Links (`autoVerify`) / Universal Links (AASA).
- iOS: app extensions, App Groups shared containers, `UIActivity`/share extensions, custom pasteboards, XPC.

**PLATFORM-2 (WebViews)**
- JS bridges: Android `addJavascriptInterface`, iOS `WKScriptMessageHandler`. Any page loaded in that WebView can call
  them. Restrict loaded origins (allowlist in `shouldOverrideUrlLoading` / `decidePolicyFor`), check
  `message.frameInfo.securityOrigin`/`isMainFrame`, never return tokens, keep the bridge API minimal.
- `setAllowFileAccess(true)`, `setAllowFileAccessFromFileURLs`, `setAllowUniversalAccessFromFileURLs`, iOS
  `allowFileAccessFromFileURLs` → local file theft from loaded content.
- JavaScript enabled + loading untrusted/HTTP content; mixed content; `evaluateJavaScript` with interpolated strings
  (use `callAsyncJavaScript(arguments:)` / JSON-encode).
- UIWebView is deprecated/rejected; RN WebView `originWhitelist={['*']}` + `onMessage` handlers that trust any origin.

**PLATFORM-3 (UI)**
- Sensitive data masked, screenshots/app-switcher protected for sensitive screens, tapjacking protection on Android
  (`filterTouchesWhenObscured`) for confirmation buttons, no sensitive data in notifications.

## M6. MASVS-CODE

**CODE-1 (current platform)** minSdk/iOS deployment target reasonably current. **CODE-2 (forced update)** a way to
block vulnerable app versions. **CODE-3 (no known-vulnerable components)** check Podfile.lock / Package.resolved /
gradle dependencies / pubspec.lock / package-lock. **CODE-4 (validate untrusted input)** local SQLite injection,
JSON/Codable with unexpected types, `NSKeyedUnarchiver` without `requiresSecureCoding`, Java deserialization of
Parcelables/Serializables from Intents, zip slip in downloaded archives, format strings.

## M7. MASVS-RESILIENCE (defense in depth — usually hardening)

Only required for high-risk apps (finance, health, DRM, games with economies): jailbreak/root detection,
anti-debugging, anti-tampering/repackaging (Play Integrity API, App Attest/DeviceCheck verified **server-side**),
obfuscation (R8 full mode, `minifyEnabled true`). Never rely on these for authorization. `android:debuggable="true"`
in a shipped build is a real vulnerability (medium — see the severity precedents).

## M8. MASVS-PRIVACY

- Minimal permissions; runtime permission rationale; no unnecessary location/contacts/photos.
- iOS **Privacy Manifest** (`PrivacyInfo.xcprivacy`) with required-reason APIs and tracking domains; ATT prompt when
  tracking; Android Data safety form consistent with code.
- No device identifiers/PII to analytics without consent; account deletion available in-app (App Store requirement).

## M9. Backend coupling (where most mobile breaches actually happen)

- The app talks to BaaS directly → audit Firebase rules / Supabase RLS (see api-backend.md B4/B5).
- Third-party API keys in the app (OpenAI, Maps without restrictions, SendGrid, Twilio, AWS) → move behind your own
  backend endpoint with auth + per-user rate limits; restrict keys that must remain (bundle ID / SHA-1 restrictions).
- API endpoints the app calls: same web/API checklist (IDOR is extremely common on mobile backends because "nobody
  sees the URLs").
