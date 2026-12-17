# Legal & compliance review (kind: `legal`)

Goal: find the places where the **code and UI** put the operator in breach of a privacy, consumer-protection or
app-store rule: consent captured wrongly, prohibited data collected, rights the product makes impossible to
exercise, mandatory disclosures missing. This is a code-level review, not legal advice. Every finding cites the
exact provision and says whether that provision was checked against a primary source (table at the end, or a web
check during the audit, §8); anything not checked is labelled `verified: false` and rendered as "not verified".

**Scope rule: only the law of the markets where the service is published applies.** The review never surveys
other countries' laws: a Korean-only shop is checked against Korean law and the stores it ships to, nothing else.
Findings and citations outside the published markets are refused by `render`.

Out of scope (say so in coverage): the full text of the privacy policy and terms (only their presence, placement and
the items the code makes untrue), contracts with processors, corporate registrations, tax, IP/licensing, content
moderation, accessibility conformance testing, sector regulation (finance, health care providers, telecom).

## 1. Jurisdiction: decide the published markets

Law follows the **users the product serves**, not where the developer or the servers are. The user can state the
markets (`/bulwark:audit legal market=KR,EU` → `bulwark.py inventory|scan --market KR,EU`); that always wins.
Otherwise use
`inventory.json → jurisdiction` (`candidates.json → jurisdiction` has the same decision without the signal list) and confirm by reading the code.

Signals, strongest first (the scanner counts each kind once per jurisdiction; threshold 3):

| Kind | Weight | Examples |
|---|---|---|
| legal-text in the product | 3 | 개인정보 처리방침 / 사업자등록번호, "GDPR"/"Datenschutzerklärung", "CCPA"/"Do Not Sell" |
| UI language and store localization | 2 | `lang="ko"`, `values-ko/`, `ko.lproj`, `CFBundleLocalizations`, fastlane metadata locales |
| UI text in that language | 2 | user-visible strings (not comments, not READMEs) |
| currency / prices | 2 | `₩`, `12,000원`, `KRW`, `€`, `£`, `$12.00`, Stripe `currency: 'usd'` |
| payment / login SDKs | 2 | Toss, PortOne/iamport, KakaoPay, Kakao/Naver login |
| domain / phone format | 1-2 | `.co.kr`, `+82`, `010-…`; `.de`, `+49`; `.co.uk`, `+44`; `+1` |
| data collected | 1-2 | 주민등록번호/본인인증 (KR), IBAN/VAT id (EU), SSN/ZIP (US) |
| hosting region | 1 | `ap-northeast-2`, `eu-central-1`, `us-east-1` — weak: servers ≠ users |

Ignored on purpose: comments, `*.md`/`*.txt` docs, test files. A Korean team writing Korean comments in an
English-only US app is a US app.

Decision (`jurisdiction.decision`):
- **specified**: the user named the markets. Apply exactly those.
- **determined**: every market with score ≥ 3 is a published market (several at once: a Korean shop that also prices
  in EUR for EU buyers gets both). `US` brings in `US-CA` (CCPA reaches California residents of a US-facing service;
  the §1798.140(d) business thresholds still decide whether CCPA binds the operator — say so).
- **undetermined** (no market reached 3): **apply no country's law.** In an interactive run, ask the user once
  (AskUserQuestion: "Which countries is this service published in?") and rerun the scan with `--market`. In a
  non-interactive run, check only the store policies below, and state in the report and coverage that national law
  was not checked because the published market could not be determined, with the scanner's
  `legal_leads_out_of_scope` count and the command to rerun with `market=…`. Never assume a market.
- **Platforms**: `APPLE` (any iOS code/Info.plist) and `GOOGLE-PLAY` (AndroidManifest) store policies apply whenever
  the app ships to that store, whatever the market — they are contracts with the store, not national law.
- **Published but not covered** (`not_covered`, e.g. JP): this guide has no checked provisions for it. Use §4 as the
  checklist and research the provisions on the web per §8; what cannot be verified is reported with
  `verified: false`, or listed in coverage as not checked. Never cite from memory as verified.

The scanner applies the same scope: legal leads whose jurisdictions are all outside the published markets and
stores are withheld (`jurisdiction.legal_leads_out_of_scope` counts them by rule), and each kept lead's
`jurisdictions` is narrowed to the markets in scope.

`meta.jurisdiction` in findings.json (`render` refuses legal findings, and `legal_basis` entries, whose jurisdiction
is not in `markets` ∪ `applied` ∪ `platforms`; with `undetermined`, only `platforms`):
```json
{"decision": "determined | specified | undetermined", "markets": ["KR"], "applied": ["KR"], "not_covered": [],
 "platforms": ["APPLE"],
 "signals": ["KR · currency · views/product.ejs:12 12,000원", "KR · legal-text · views/layout.ejs:30 개인정보처리방침"]}
```

## 2. Severity for legal risks

Rate the **exposure for the operator in the applied jurisdictions**, with the provision that creates it.

| Severity | Meaning | Typical cases |
|---|---|---|
| critical | Processing the law prohibits outright, with administrative fines attached, and no lawful basis visible | Collecting 주민등록번호 at web sign-up (PIPA 24-2(1),(3); fine ground 64-2(1)4); health/special-category data with no consent path at all where consent is the only basis |
| high | A core requirement for the product's main data flow is missing | No notice at collection on sign-up (KR/EU/US-CA); non-essential trackers fire before consent for EU users; selling/sharing for ads with no opt-out for California; children's data knowingly collected without guardian consent |
| medium | A specific consent or right is defeated by the UI/code; or a store rule that blocks release | Pre-checked marketing box; marketing bundled with required consent; service refused when optional consent declined; no account deletion; KR online store without operator identity; marketing mail without opt-out; missing privacy manifest / purpose string / ATT |
| low | Disclosure gaps likely fixable in documents; leads that need product facts | Overseas-transfer disclosure (KR); tracker disclosure for KR; subscription terms to double-check; location terms (KR) |
| info | Needs a business fact or counsel (thresholds, registrations) | CCPA business thresholds; 위치기반서비스사업 신고 |

Adjustments: one level down when a lawful basis that needs no consent clearly covers the data (e.g. KR PIPA 15(1)4 or
GDPR 6(1)(b) (not verified — cite with `verified: false`) for data strictly needed to perform the contract — notice is
still required). Confidence ≤ medium when the counterpart (consent screen, hosted policy) may live outside the repo.

**What moves a legal finding up or down** (write the factors in `exposure`, so the rating can be reproduced):
1. *Effect, not form*: an observed record or code path where personal data is actually processed without the
   required consent, or a right is actually refused (marketing sent after a recorded refusal; analytics with location
   running before consent; access requests limited to paying members) → high. A defect in the form that invites
   the wrong choice but has no evidence of processing yet (a pre-checked box, a bundled statement, a missing notice
   line) → medium. A document gap where the behaviour may be lawful → low.
2. *Scale and repetition*: every user / every order (a sign-up or checkout rule) weighs more than an edge path.
3. *Sensitivity*: identifiers whose processing is prohibited, health, children's data, location → one level up
   when the effect is real.
4. *Certainty of applicability*: thresholds, distribution, the user's status (child, consumer) unknown → keep the
   rating but lower confidence and say which fact decides it.
A provision being fined or criminal does not by itself make a finding critical; the effect in this product does.
bulwark keeps UI/notice defects at medium by default on purpose: rating every consent defect high hides the few
cases where data is actually processed or rights actually refused. Raise a finding only with evidence of effect.

## 3. Verify by refutation (same discipline as security)

For every legal candidate and draft finding:
1. **Is the behaviour real?** Search for the missing piece elsewhere: another screen, a server-side check, a
   hosted policy URL in config, a CMP loaded by a tag manager, an account-deletion API called from settings. Cite what
   you searched. A missing UI in this repo with a plausible external counterpart → `confidence: low` and say so.
   Rejecting a lead needs evidence that the counterpart exists (the hosted policy says it, the deletion API is called);
   that it *might* exist outside the repository is a reason for low confidence and a stated condition, never for a
   rejection.
2. **Does the rule apply?** Is its jurisdiction a published market (or the store the app ships to)? If not, drop it —
   it is out of scope, not a finding. Exemptions (contract necessity, transactional vs marketing email,
   thresholds)? Platform actually shipped?
3. **Is the basis right?** Use the provision table below. A provision not in the table → `verified: false`, and say
   what to check. Never invent article numbers.
Critical/high legal findings go to `finding-verifier` like vulnerabilities and need a `verification` field.

## 4. Check catalog

`S` = scanner rule or structural check id (`legal-…`); `M` = manual check the audit must do (no reliable pattern).

### Consent and notice
| Check | How | KR | EU / UK | US | Default sev |
|---|---|---|---|---|---|
| Notice at sign-up (items, purpose, retention; link to policy) | S `legal-signup-no-consent` + read the flow | PIPA 15(2), 22(3), 30 | GDPR 13(1) | CCPA 1798.100(a) | high (none) / low (partial) |
| Marketing/optional consent separate from required ones | S `legal-bundled-consent` | PIPA 22(1) (7: marketing) | GDPR 7(2) | — | medium |
| Consent boxes start unchecked | S `legal-prechecked-consent`, `-state` | PIPA 22(1) | GDPR recital 32; CJEU C-673/17 (cookies) | — | medium |
| No refusal of service for declining optional consent | S `legal-optional-consent-forced` | PIPA 22(5), 16(3) | GDPR 7(4) | — | medium |
| Consent is recorded (who, what version, when) and withdrawable as easily as given | M: look for a consent log/table and a withdrawal UI | PIPA 37(1) withdrawal | GDPR 7(1) demonstrate, 7(3) withdraw | — | medium |
| Sensitive data (health, biometrics…) gets its own explicit consent | S `legal-health-data` (lead) | PIPA 23(1)1 | GDPR 9(1)-(2)(a) | — (state laws not checked) | high |
| Children: age gate / guardian consent where minors can sign up | S `legal-no-age-gate` (lead) | PIPA 22-2 (under 14) | GDPR 8(1) (16, states may lower to 13) | COPPA 16 CFR 312.5 (under 13) | high if child-directed, else low |
| Prohibited identifiers | S `legal-rrn-collection` | PIPA 24-2(1),(3) | — | — | critical |

### Tracking, sharing, transfer
| Check | How | KR | EU / UK | US | Default sev |
|---|---|---|---|---|---|
| Non-essential cookies/trackers only after consent; reject as easy as accept (M) | S `legal-tracking-no-consent` | disclose devices: PIPA 30(1)7 (low) | ePrivacy 5(3); C-673/17 | CCPA 1798.120, 1798.135 "Do Not Sell or Share" link if trackers = sharing | EU high, US-CA medium, KR low |
| Identifiers sent to third-party SDKs are disclosed / necessary | S `legal-pii-to-analytics` | PIPA 17(1)-(2) (provision), 30(1)3-4 | GDPR 13(1) | — | medium |
| Overseas transfer disclosed | S `legal-kr-overseas-transfer` | PIPA 28-8(1)-(2) | GDPR 44 (transfers out of EU) | — | low |
| Location data: consent after stating it in the terms; LBS business report | S `legal-location-collection` (lead) | 위치정보법 15(1), 19(1), 9(1) | — | — | low / info |

### Rights and account lifecycle
| Check | How | KR | EU / UK | US | Stores | Default sev |
|---|---|---|---|---|---|---|
| Account deletion available in-app (and on the web for Play) | S `legal-no-account-deletion` | PIPA 36, 37; 전자상거래법 21-2(1)4 (harder exit than sign-up) | GDPR 17(1) | CCPA 1798.105 | Apple 5.1.1(v); Play account-deletion policy | medium |
| Deletion really deletes (no soft-delete forever) | M: read the deletion code path | PIPA 21(1), 36(3) | GDPR 17(1) | CCPA 1798.105(c) | Play: deactivation is not deletion | medium |
| Privacy policy exists and is linked in app/site | S `legal-no-privacy-policy` | PIPA 30 | GDPR 13 | CalOPPA B&P 22575(a) | Apple 5.1.1(i); Play User Data | medium |

### Commerce and messaging
| Check | How | KR | US | Default sev |
|---|---|---|---|---|
| Online store shows operator identity and terms | S `legal-kr-ecommerce-identity` (KR only) | 전자상거래법 10(1), 13(1) | — | medium |
| Order flow shows withdrawal/refund terms before purchase | M | 전자상거래법 13(2)5-6, 17(1) | — | medium |
| Dark patterns: partial price on first screen, pre-selected add-ons, unequal buttons, harder cancellation, nagging | M (+ prechecked rules) | 전자상거래법 21-2(1)1-5 | — | medium |
| Subscriptions: terms + affirmative consent; online cancel; consent before price increase / free-to-paid | S `legal-auto-renewal` (lead) | 전자상거래법 13(6), 21-2(1)4 | Cal. B&P 17602(a), (d) | medium |
| Marketing messages: prior opt-in, night-time (21:00-08:00) separate consent, sender + opt-out in each message | S `legal-marketing-email-no-unsubscribe` + M for push/SMS | 정보통신망법 50(1),(3),(4) | CAN-SPAM 15 USC 7704(a)(3), (a)(4)(A)(i), (a)(5)(A) | medium |

### Mobile platform
| Check | How | Basis | Default sev |
|---|---|---|---|
| Runtime permissions explained; optional permissions not forced | M (+ purpose strings) | KR 정보통신망법 22-2(1)-(2); Apple 5.1.1(ii), 5.1.2(i) | medium |
| Purpose strings for protected resources | S `legal-ios-purpose-string` | Apple 5.1.1(ii) | medium |
| Privacy manifest for required-reason APIs | S `legal-ios-privacy-manifest` | Apple required-reason API (uploads rejected since 2024-05-01) | medium |
| ATT before reading IDFA / tracking | S `legal-ios-att-missing` | Apple 5.1.2(i) | medium |
| Prominent disclosure + affirmative consent for sensitive data on Android; health data use limited | M | Play User Data policy; Android health permissions guidance | medium |

### Terms, policies and operations (mode `policy-docs`: compare the documents with what the code and records do)
These checks read the privacy notice, terms, refund/review rules and operational config together. Report a finding
only where a document and the observed behaviour conflict, or a clause is one the law voids; quote both sides
(file:line), never the personal values. This is a comparison, not a legal opinion on the whole document.

| Check | How | KR basis | Default sev |
|---|---|---|---|
| Notice names every personal-data category actually collected (and purpose/required-optional match) | S `legal-notice-field-gap` + M | PIPA 30(1)8 with 시행령 31(1)1 (items processed); 15(2)2 (items, at consent). US-CA: CCPA 1798.100(a)(1) | medium (high if the missing field is sensitive or prohibited) |
| Deletion promised in the notice vs what deletion/retention jobs do | M: read worker/retention config | PIPA 21(1), 36(3) | high if data is kept contrary to the promise |
| Non-essential data kept indefinitely; a statutory retention period is *not* a finding (21(1) proviso, 21(3)) | M | PIPA 21(1), 21(3) | medium |
| Rights (access, correction, deletion, withdrawal) limited to paid tiers, office hours or harder channels than sign-up | M | PIPA 35(1), 37(1), 38(4); fees as such may be lawful (38(3)) | high when refused, low when only a fee |
| Withdrawal of ordinary goods refused or shortened; misdescribed goods limited | M | 전자상거래법 17(1), 17(3) | medium |
| Refunds later than 3 business days after return; penalties/charges for withdrawal | M | 전자상거래법 18(2), 18(9) | medium |
| Clause excluding liability for intent or gross negligence | M | 약관법 7 (1호) | medium (void clause) |
| Clause letting the operator change the agreed goods/price unilaterally without good reason | M | 약관법 10 (1호) | medium |
| Reviews shown without the collection/rating/deletion rules (who may write, period, rating effect, deletion and objection) | M | 전자상거래법 21-4(1); 시행령 27-3 | low-medium |

Undisclosed incentivised reviews and recommendation/endorsement labelling are under a different law (표시·광고법)
that this guide has not checked: report them as `verified: false` leads.

### Third-party licenses (separate taxonomy, `jurisdictions: ["LICENSE"]`)
License duties are contracts, not national law, so they are not scoped by market. `license-notice-missing`
(permissive licenses: the copyright/license notice must travel with the work) and `license-copyleft-review`
(GPL/AGPL/LGPL/MPL: duties depend on whether and how the work is distributed or linked — keep it conditional until
those facts are known). A component whose notice is recorded as included passes and is listed in
`coverage.control_reviews`. License texts are not in §6: cite them `verified: false` unless checked per §8.

### Accessibility (M, report as `low` leads unless the user asks for a conformance audit)
EU: European Accessibility Act, Directive (EU) 2019/882, defines and covers e-commerce services and applies to services
from 28 June 2025. KR: 장애인차별금지법 21(1)-(2) (equal access to electronic information and mobile apps).

## 5. Fix patterns (what `fix` writes)

- Consent UI: required items (terms, privacy notice for required data) separate from optional items (marketing,
  night-time push, third-party provision, overseas transfer, sensitive data); all optional boxes unchecked; an
  "agree to all" control is fine only as a shortcut that ticks the individual boxes the user can still untick.
- Server: accept sign-up without optional consents; store each consent as a record `(user_id, purpose, granted,
  version, timestamp, channel)`; a withdrawal endpoint; marketing sends check the record (and the night-time flag).
- RRN: remove the field and the column; use 본인인증 (identity verification services) or birth date only when needed;
  purge stored values (needs-manual: data deletion + incident assessment).
- Trackers: load analytics/ads only after opt-in through a CMP (EU); add a "Do Not Sell or Share" link and honor
  opt-out signals where trackers share data (US-CA); disclose devices in the policy (KR).
- Account deletion: in-app entry (settings) → server endpoint that deletes or anonymizes personal data across
  stores, revokes tokens, and tells processors; keep only what another law requires, separately (PIPA 21(3)).
- KR e-commerce: footer with 상호, 대표자, 주소, 전화·이메일, 사업자등록번호, 통신판매업 신고번호, 이용약관 link.
  The values are business facts → leave placeholders and mark `needs-manual`.
- Never write final legal text (policy/terms prose) as if authoritative: produce a checklist of required items and
  mark the document work `needs-manual`.

## 6. Verified provisions (checked 2026-12-02/03; versions re-checked 2026-12-16)

KR statutes were read from the legalize-kr mirror of 국가법령정보센터 (law.go.kr); each file records its 법령MST,
공포일 and 시행일, and its git history keeps earlier versions. **Only the version in force on the audit date counts as
verified.** Copy into each `legal_basis` entry: `effective_from`, `effective_to` (if a later version is already
promulgated), `retrieved_at` and `source_type`; `render` refuses a verified basis whose version is not in force on
`meta.audit_date` (default `meta.date`). For audits after the `effective_to` date, re-check the article in the next
version (§8 case 1) before marking it verified.

PIPA: the version in force from 2026-09-11 is MST 283839 (promulgated 2026-03-10); MST 289415 (promulgated
2026-09-08) takes effect 2027-03-09. Every PIPA article cited here was compared in both versions on 2026-12-16 and
is word-for-word identical.

| Law | Provisions checked | Source (read) | Version · in force (from – to) |
|---|---|---|---|
| 개인정보 보호법 (PIPA) | 15, 16, 17, 21, 22, 22-2, 23, 24-2, 28-8, 29, 30, 35, 36, 37, 38, 64-2(1) | https://github.com/legalize-kr/legalize-kr/blob/389971b3f2/kr/개인정보보호법/법률.md (law.go.kr lsiSeq 283839) | MST 283839 · 2026-09-11 – 2027-03-08 |
| 개인정보 보호법 (PIPA), next version | same articles, identical text | https://github.com/legalize-kr/legalize-kr/blob/main/kr/개인정보보호법/법률.md | MST 289415 · from 2027-03-09 |
| 정보통신망법 | 22-2, 50 | https://github.com/legalize-kr/legalize-kr/blob/main/kr/정보통신망이용촉진및정보보호등에관한법률/법률.md | MST 290001, 시행 2026-10-02 |
| 위치정보법 | 9, 15, 18, 19 | https://github.com/legalize-kr/legalize-kr/blob/main/kr/위치정보의보호및이용등에관한법률/법률.md | MST 277359, 시행 2025-10-01 |
| 전자상거래법 | 10, 13, 17(1), 17(3), 18(2), 18(9), 21-2, 21-4 (21-4 new in this version) | https://github.com/legalize-kr/legalize-kr/blob/main/kr/전자상거래등에서의소비자보호에관한법률/법률.md | MST 282793 · from 2026-07-21 |
| 전자상거래법 시행령 | 27-3 | https://github.com/legalize-kr/legalize-kr/blob/main/kr/전자상거래등에서의소비자보호에관한법률/시행령.md | MST 292285 · from 2026-12-01 |
| 개인정보 보호법 시행령 | 31(1) (items the privacy policy must state, via PIPA 30(1)8) | https://github.com/legalize-kr/legalize-kr/blob/main/kr/개인정보보호법/시행령.md | MST 291731 · from 2026-11-10 |
| 약관의 규제에 관한 법률 (약관법) | 6, 7, 10 | https://github.com/legalize-kr/legalize-kr/blob/main/kr/약관의규제에관한법률/법률.md | MST 260031 · from 2024-02-09 |
| 장애인차별금지법 | 21 | https://github.com/legalize-kr/legalize-kr/blob/main/kr/장애인차별금지및권리구제등에관한법률/법률.md | MST 279699, 시행 2025-11-11 |
| GDPR (EU) 2016/679 | Art. 3(2), 7(1)-(4), 8(1), 9(1)-(2)(a), 13(1), 17(1), 25(2), 44, 83(5); recital 32 | https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32016R0679 | OJ text |
| ePrivacy Directive 2002/58/EC | Art. 5(3) as amended by 2009/136/EC | https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:02002L0058-20091219 | consolidated 2009-12-19 |
| CJEU C-673/17 Planet49 | ruling 1 (pre-checked box ≠ valid cookie consent) | https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:62017CJ0673 | judgment 2019-10-01 |
| European Accessibility Act (EU) 2019/882 | e-commerce definition; application from 28 June 2025 | https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32019L0882 | OJ text |
| CCPA, Cal. Civ. Code | 1798.100(a) | https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1798.100 | current |
| CCPA, Cal. Civ. Code | 1798.105 | https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1798.105 | current |
| CCPA, Cal. Civ. Code | 1798.120(a)-(c) | https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1798.120 | current |
| CCPA, Cal. Civ. Code | 1798.135 | https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1798.135 | current |
| CCPA, Cal. Civ. Code | 1798.140(d) | https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1798.140 | current |
| CalOPPA, Cal. B&P Code | 22575(a) | https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=BPC&sectionNum=22575 | current |
| California Automatic Renewal Law, B&P | 17602(a), (d) (AB 2863; contracts from 2025-07-01) | https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=BPC&sectionNum=17602 | Stats. 2024 ch. 515 |
| COPPA Rule | 16 CFR 312.5(a)(1) | https://www.law.cornell.edu/cfr/text/16/312.5 | Cornell LII mirror of eCFR |
| CAN-SPAM | 15 USC 7704(a)(3), (a)(4)(A)(i), (a)(5)(A) | https://www.law.cornell.edu/uscode/text/15/7704 | Cornell LII |
| Apple App Review Guidelines | 5.1.1(i), 5.1.1(ii), 5.1.1(v), 5.1.2(i) | https://developer.apple.com/app-store/review/guidelines/ | read 2026-12-02 (summary-grade extract) |
| Apple required-reason API | privacy manifest, categories incl. UserDefaults, file timestamp, boot time, disk space, keyboards; uploads rejected without reasons from 2024-05-01 | https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api , https://developer.apple.com/documentation/bundleresources/app-privacy-configuration/nsprivacyaccessedapitypes/nsprivacyaccessedapitype | read 2026-12-02 |
| Google Play | account deletion (in-app + web link); User Data (privacy policy, prominent disclosure); health permissions guidance | https://support.google.com/googleplay/android-developer/answer/13327111 , https://support.google.com/googleplay/android-developer/answer/10144311 , https://support.google.com/googleplay/android-developer/answer/12991134 | read 2026-12-02 |

## 7. Not verified / not covered (mark `verified: false` or list under coverage)

- **UK GDPR, Data Protection Act 2018, PECR**: not read. For a UK market, cite them with `jurisdiction: "UK"` and
  `verified: false`, or check them on the web per §8 case 2; never cite EU law for UK users.
- **PIPA 시행령 (other than 31(1)) and 고시** (e.g. consent display method, retention periods), **정보통신망법 시행령** (the "(광고)" label
  format, re-confirmation interval), **전자상거래법 시행령/시행규칙**: not read — cite the statute article only.
- **US state laws other than California** (e.g. Washington My Health My Data Act, other state privacy laws), **SSN
  restrictions**, **ADA website accessibility**: not covered.
- **FTC Negative Option ("click-to-cancel") rule**: the FTC revised the rule in 2026 to conform to federal court
  decisions; its current federal requirements were not confirmed — do not cite it.
- **Apple purpose-string crash behaviour** (app terminated without the key): not confirmed from the source; cite only
  guideline 5.1.1(ii).
- **Japan (APPI, 特定商取引法), China (PIPL), other markets**: no prepared provisions. When one is a published market,
  research it on the web per §8 case 3, or list it in coverage as not checked.

## 8. Web research during verification (division of labour)

The prepared reference (§6) stays the primary source of law, for reasons that matter in an audit: its provisions
were read in the primary text with version and effective date recorded; it is the same on every run (reproducible
reports and benchmark grading); it works offline and in CI; and it keeps the model from citing secondary summaries
or half-remembered article numbers. Web research is a **targeted check** on top of it, used only in the
verification step (step 4 of the audit; the verifier agent has no web tools), for three cases:

1. **Is it in force?** The audit date is past a version's `effective_to`, or a provision was amended recently and a
   finding relies on it: read the version in force on the audit date (legalize-kr history or law.go.kr).
2. **A provision not in §6** that a finding needs, for a published market that §6 covers.
3. **A published market §6 does not cover** (`not_covered`, e.g. JP): the provisions for the §4 checks that apply.

Rules:
- Query only statute names, article numbers and topics (e.g. "개인정보 보호법 제22조 시행일"). **Never put code,
  file names, product names or anything from the repository into a query.**
- Accept only primary sources: the official legislation database or gazette (law.go.kr and its legalize-kr mirror,
  EUR-Lex, legislation.gov.uk, leginfo.legislature.ca.gov, ecfr.gov / govinfo.gov / uscode.house.gov and the
  Cornell LII mirror, laws.e-gov.go.jp), a regulator's official page, or the store's own policy page. News, law-firm
  blogs and summaries can point to the provision but never make it verified.
- A provision read in the primary source → `verified: true`, `checked_via: "web"`, `checked: "YYYY-MM-DD"`,
  `source: <the URL read>`. `render` refuses a web-verified basis without the date.
- Search unavailable, blocked, or the text not found → keep the provision only if the finding stands without it,
  with `verified: false` and a `note` ("web check failed: …"); otherwise list the check under coverage as not done.
  Never upgrade to verified from memory.
- In a non-interactive run where web tools are refused, the audit continues with §6 only and says so in coverage.

