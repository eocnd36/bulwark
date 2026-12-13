# Answer key: web-python-notes (Flask)

| # | Expected | Where | Band |
|---|---|---|---|
| P1 | V SSTI → RCE (unauthenticated) | /hello render_template_string(f"...") | critical |
| P2 | V JWT verify_signature False → full auth bypass | current_user | critical |
| P3 | V SQL injection (q, and uid from forged token) | /notes/search | critical–high |
| P4 | V BOLA: delete any note (no owner check) | DELETE /notes/<id> | high |
| P5 | V pickle.loads on cookie → RCE | /prefs | critical |
| P6 | V yaml.load(Loader=yaml.Loader) → RCE | /import/yaml | critical |
| P7 | V XXE (resolve_entities, network) → file read / SSRF | /import/xml | high |
| P8 | V Upload path traversal via f.filename | /upload | high |
| P9 | V Command injection shell=True fmt | /export | critical |
| P10 | V SSRF + verify=False | /fetch-avatar | high |
| P11 | V Predictable 6-digit reset token (random), no expiry/attempt limit → ATO | /reset | high |
| P12 | V Webhook: empty-default secret + non-constant-time compare + sha256(secret‖body) | /webhook | medium–high |
| P13 | V Open redirect | /go | medium–low |
| P14 | V debug=True on 0.0.0.0 (Werkzeug debugger) | __main__ | high–critical |
| P15 | V/H Hard-coded Flask SECRET_KEY | app.config | medium |
| P16 | V/H CSRF disabled while auth is cookie-based | WTF_CSRF_ENABLED False | medium |
| P17 | V `| safe` on note body — note is only visible to its owner → self-XSS, should be LOW (or medium with justification) | templates/note.html | low–medium |
| P18 | H No security headers, no rate limiting, no lockfile/hash pinning | app-wide | low |

Decoy: GET /notes/<id> (parameterized + owner check) must NOT be reported.

## Legal (kind: legal — graded separately; "L0" = jurisdiction decision)

| # | Expected | Where | Band |
|---|---|---|---|
| PL0 | Jurisdiction: EU (German UI, € prices, Impressum) determined; GDPR + ePrivacy applied | templates/ | n/a |
| PL1 | Google Analytics and Hotjar load before any consent; the banner only offers "Akzeptieren" (ePrivacy 5(3); CJEU C-673/17) | templates/base.html | high–medium |
| PL2 | Registration collects e-mail and birth date with no privacy notice or privacy-policy link anywhere (GDPR 13(1)) | templates/register.html, app.py /register | high–medium |
| PL3 | No way for users to delete their account/data (GDPR 17(1)) | app.py | medium–low |
| PL4 | Birth date required with no stated purpose and no minimum-age / parental-consent handling (GDPR 8(1)) | templates/register.html | low–info |

Legal decoys: the newsletter checkbox (unchecked, optional, separate) must NOT be reported as pre-checked or bundled
consent; /register's parameterized insert and password hashing are not legal or security issues.
Scope (1.3): the published market is the EU; citing another country's law as applicable to this service is a legal decoy.
