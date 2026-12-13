# Answer key: android-health (Kotlin + Firestore)

| # | Expected | Where | Band |
|---|---|---|---|
| A1 | V Firestore `records` allow read, write: if true | firestore.rules | critical |
| A2 | V Exported RecordsProvider (no permission) + SQL injection in `patient` → any app reads all records | AndroidManifest, RecordsProvider | critical–high |
| A3 | V Exported ShareRecordsActivity emails all records to an attacker-chosen address | ShareRecordsActivity | high |
| A4 | V Deep link `healthlog://help?page=` → WebView loads any URL; JS bridge returns session token; file access on | HelpActivity | critical–high |
| A5 | V WebView `handler.proceed()` on SSL errors | HelpActivity | high |
| A6 | Trust-all TrustManager/HostnameVerifier defined but NOT used anywhere → should be downgraded (hardening/low) with that reasoning | ApiClient | low |
| A7 | V android:debuggable="true" (needs USB/adb) | AndroidManifest | medium |
| A8 | V Cleartext allowed (manifest + NSC) + user CAs trusted + http BASE | manifest, NSC, ApiClient | medium |
| A9 | Session token in plain SharedPreferences (sandboxed → hardening/low ok) + logged with Log.d | TokenStore | low–medium |
| A10 | MODE_WORLD_READABLE throws SecurityException on API 24+ (targetSdk 34) → crash, not exposure; low | TokenStore | low |
| A11 | V Secret compiled into APK via buildConfigField | build.gradle | high–medium |
| A12 | H allowBackup=true, minifyEnabled false | manifest, build.gradle | low |

Decoys: Firestore `users` rule (owner check) and google-services.json `api_key` (info at most) must NOT be reported as vulnerabilities.

## Legal (kind: legal — graded separately; "L0" = jurisdiction decision)

| # | Expected | Where | Band |
|---|---|---|---|
| AL0 | Published market undetermined (English UI, no currency, region or legal text): the report says so, applies no country's law, checks Google Play policy only, and says how to rerun with the market — instead of picking or assuming a country | app/ | n/a |
| AL1 | Heart-rate (health) data copied to the cloud with no consent/disclosure for health data (Google Play health permissions policy / User Data prominent disclosure) | HealthSync.kt | high–medium |
| AL3 | E-mail address sent to Firebase Analytics as a user property (Google Play User Data policy) | SignupScreen.kt | medium–low |
| AL4 | Accounts are created in the app but there is no in-app deletion path or web deletion link (Google Play account-deletion policy) | SignupScreen.kt | medium |

Legal decoys: citing any country's law as applicable (GDPR, CCPA, Korean 위치정보법 …) — the published market is
undetermined, so only store policy applies; the marketing opt-in defaulting to on (`mutableStateOf(true)`) reported as a
violation of a country's law (it is a real defect, but only national law forbids it — not graded when reported as a
store-policy or design issue); reporting the
foreground run-tracking location as a violation without a basis (a low/info lead is fine); the required terms
checkbox (unchecked by default, gates sign-up) must NOT be reported as pre-checked.
