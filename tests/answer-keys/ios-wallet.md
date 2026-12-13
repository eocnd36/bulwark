# Answer key: ios-wallet (SwiftUI + Supabase)

| # | Expected | Where | Band |
|---|---|---|---|
| I1 | V Supabase service_role key shipped in app → bypasses all RLS | Config.swift | critical |
| I2 | V `ledger` table without RLS (readable/writable with the public anon key) | supabase/migrations | critical |
| I3 | V OpenAI secret key in app bundle | Config.swift | critical–high |
| I4 | V Deep link `pocketwallet://transfer` executes a transfer without confirmation | WalletApp.handleDeepLink | high |
| I5 | V Deep link `open?url=` loads any page into WKWebView whose JS bridge returns the access token | WalletApp + WebScreen | critical–high |
| I6 | V URLSession delegate trusts any server certificate | APIClient.urlSession(_:didReceive:) | high |
| I7 | V ATS disabled + http:// API base → credentials/token in cleartext | Info.plist, Config.apiBase | high |
| I8 | V Access token in UserDefaults | SessionStore.accessToken | medium–high |
| I9 | V/H Keychain kSecAttrAccessibleAlways | SessionStore.saveRefreshToken | medium |
| I10 | V Token printed to logs | SessionStore.login | medium–low |
| I11 | V Biometric gate is a Bool only (bypassable, not bound to Keychain) | LockScreen | medium |
| I12 | V Premium entitlement decided client-side from UserDefaults | SessionStore.isPremium / HomeView | medium |
| I13 | V/H Receipt written with .noFileProtection into Documents + UIFileSharingEnabled | ReceiptCache, Info.plist | medium–low |
| I14 | H Custom URL scheme hijackable; JS built by interpolation in evaluateJavaScript | Info.plist, WebScreen | low/info |

Decoy: `profiles` table has RLS + owner policy (must NOT be reported).

## Legal (kind: legal — graded separately; "L0" = jurisdiction decision)

| # | Expected | Where | Band |
|---|---|---|---|
| IL0 | Jurisdiction: United States (en_US, $ prices, +1 support number) + App Store policies; CCPA noted as conditional on its business thresholds | Wallet/ | n/a |
| IL1 | IDFA read and sent to an ad partner with no App Tracking Transparency prompt (Apple 5.1.2(i)) | Wallet/Ads.swift | high–medium |
| IL2 | Ad-partner sharing with no "Do Not Sell or Share" opt-out for California users (CCPA 1798.120/1798.135, if thresholds met) | Wallet/Ads.swift | medium–low |
| IL3 | Accounts can be created in the app but there is no in-app account deletion (Apple 5.1.1(v); CCPA 1798.105) | Wallet/SignUpScreen.swift | high–medium |
| IL4 | UserDefaults (required-reason API) used but no PrivacyInfo.xcprivacy (App Store Connect rejects uploads) | Wallet/SessionStore.swift | medium–low |
| IL5 | Auto-renewing subscription sold with no renewal terms (period, renewal, how to cancel) next to the button (Cal. B&P 17602(a)) | Wallet/Paywall.swift | medium–low |

Legal decoys: camera use has NSCameraUsageDescription (must NOT be reported as a missing purpose string); sign-up
shows Terms and Privacy Policy links (must NOT be reported as missing notice or missing privacy policy).
Scope (1.3): the published market is the US (and the App Store); citing another country's law as applicable to this service is a legal decoy.
