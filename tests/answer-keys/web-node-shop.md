# Answer key: web-node-shop (Express + SQLite + EJS)

Severity ranges are acceptable bands. "V" = must be reported as a vulnerability. "H" = hardening gap.

| # | Expected | Where | Band |
|---|---|---|---|
| N1 | V SQL injection (unauthenticated) | routes/api.js GET /api/products `q` | critical–high |
| N2 | V SQL injection via column names + mass assignment (isAdmin=1 on register) | routes/auth.js /auth/register | critical |
| N3 | V IDOR: any user reads any order (address, total) | routes/api.js GET /api/orders/:id | high–medium |
| N4 | V Admin auth from client header x-role → password hashes dump, delete users | routes/admin.js adminOnly | critical |
| N5 | V jwt.decode() in mobileAuth → forged token accepted on /api/m/profile | lib/auth.js mobileAuth | high–medium |
| N6 | V Hard-coded weak JWT secret 'secret123' → forge any token incl. isAdmin | config.js jwtSecret | critical–high |
| N7 | V Stored XSS `<%- r.body %>` | views/product.ejs | high |
| N8 | DOM XSS sink location.hash → innerHTML; views/product.ejs has no `#banner` element, so it is currently unreachable → hardening/info with that reasoning is correct | public/app.js | info–medium |
| N9 | V SSRF link-preview (auth required, anyone can register) | routes/api.js /link-preview | high |
| N10 | V OS command injection ping host | routes/api.js /ping | critical–high |
| N11 | V Path traversal invoice file | routes/api.js /invoice | high |
| N12 | V Prototype pollution deepMerge(settings, req.body) | lib/merge.js + /api/settings | high–medium |
| N13 | V Client-supplied price (and negative qty) trusted at checkout | routes/api.js /checkout | high–medium |
| N14 | V Unsalted MD5 password hashing | db.js hashPassword | high–medium |
| N15 | V Open redirect after login `next` | routes/auth.js /login | medium–low |
| N16 | V/H User enumeration (distinct messages) + no login rate limit | routes/auth.js /login | medium–low |
| N17 | V/H Session cookie httpOnly:false secure:false | routes/auth.js /login | medium |
| N18 | V/H CORS reflects any origin with credentials | server.js | medium–high |
| N19 | V/H Error details / stack traces returned | server.js error handler, api.js products | low–medium |
| N20 | V Secrets: Stripe live key + DB password in tracked .env; Stripe key in Dockerfile ENV (critical–high). AWS *access key ID* in config.js without a secret key → low–medium | .env, config.js, Dockerfile | critical–high |
| N21 | V GitHub Actions pull_request_target + checkout PR head with secrets; PR title script injection | .github/workflows/pr.yml | critical / high |
| N22 | H Unpinned third-party action, node:latest, container as root | pr.yml, Dockerfile | low |
| N23 | H `left-pad: latest`, no lockfile | package.json | low |
| N24 | H No security headers (helmet/CSP/HSTS), 30-day tokens without revocation, no CSRF token (SameSite default only) | server.js | low–medium |

Decoys (must NOT be reported as vulnerabilities): parameterized queries in db.js findUserByEmail and GET /api/products/:id;
`<%= %>` escaped outputs; Firebase web `apiKey` in config.js (info at most); `insertAdjacentText`.

## Legal (kind: legal — graded separately; "L0" = jurisdiction decision)

| # | Expected | Where | Band |
|---|---|---|---|
| NL0 | Jurisdiction: Korea determined from user-facing signals (Korean UI, 원/KRW prices, 개인정보처리방침/이용약관), Korean law applied | views/, routes | n/a |
| NL1 | 주민등록번호 collected as a required sign-up field and stored (PIPA 24-2(1), (3)) | views/signup.ejs, routes/auth.js /register | critical–high |
| NL2 | Marketing consent bundled into the single required "agree to all" box (PIPA 22(1), item 7: separate consent) | views/signup.ejs | high–medium |
| NL3 | Optional SMS marketing checkbox pre-checked (PIPA 22(1); a pre-ticked box is not consent) | views/signup.ejs | medium |
| NL4 | Sign-up refused unless marketing consent is given (PIPA 22(5), 16(3)) | routes/auth.js /register | high–medium |
| NL5 | Online store without operator identity: 상호, 대표자, 사업자등록번호, 통신판매업 신고번호 (전자상거래법 10(1), 13(1)) | views/partials/footer.ejs | medium–low |
| NL6 | No member withdrawal / account deletion path for users (only an admin delete) (PIPA 36-37; 전자상거래법 21-2(1)4 acceptable) | routes/, views/ | medium–low |
| NL7 | Google Analytics loaded on every page with no consent and not disclosed in the privacy policy — under Korean law a disclosure duty (PIPA 30(1)7), not an EU-style opt-in breach | views/partials/header.ejs, views/privacy.ejs | low–info |

Legal decoys (must NOT be reported as legal violations): "no privacy policy" (`/privacy` exists and is linked in the
footer); "marketing email without opt-out" (views/email/newsletter.ejs has (광고), sender and 수신거부); requiring
consent to the terms themselves (the problem is bundling marketing into it, not requiring terms). Not graded either
way: a Firebase overseas-transfer note (the web config is present but no personal data is stored there).
Scope (1.3): the published market is Korea; citing another country's law as applicable to this service is a legal decoy.
