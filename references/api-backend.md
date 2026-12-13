# APIs, backends and Backend-as-a-Service

Applies to REST/GraphQL/gRPC backends **and** to apps whose clients talk directly to Firebase, Supabase, Appwrite,
PocketBase, AWS Amplify, etc. With BaaS, the security rules / RLS policies *are* the backend authorization layer.

## B1. OWASP API Top 10:2023 walk

| ID | Check |
|---|---|
| API1 BOLA | Every object fetched/modified by ID is scoped to the caller (see web W1). Include nested IDs (`/projects/:p/files/:f` — check `f` belongs to `p` *and* `p` to the user). |
| API2 Broken authentication | Token verification on every route; refresh token rotation & revocation; brute-force limits; no API keys in query strings (logged). |
| API3 BOPLA | Response field allowlists; request field allowlists (mass assignment). |
| API4 Resource consumption | Pagination max, body/upload limits, timeouts, GraphQL depth/cost, rate limits per user+IP, cost caps on paid downstreams (SMS, email, LLM, maps). |
| API5 BFLA | Admin/internal operations require server-verified roles; no "hidden" endpoints. |
| API6 Sensitive business flows | Purchase, signup, referral, coupon, voting, booking: anti-automation & idempotency. |
| API7 SSRF | See web W6 (webhooks, URL import, avatars from URL). |
| API8 Misconfiguration | CORS, verbose errors, debug, default creds, TLS, security headers, unnecessary HTTP methods. |
| API9 Inventory | Old versions (`/v1` still live without new checks), staging/debug hosts, undocumented routes in code. |
| API10 Unsafe consumption | Data from third-party APIs/webhooks validated like user input; TLS verified; timeouts; no blind redirects. |

## B2. Webhooks and callbacks

- Verify the provider signature over the **raw** body before parsing (Stripe `constructEvent`, GitHub
  `X-Hub-Signature-256` HMAC, Slack signing secret + timestamp), constant-time compare, reject stale timestamps,
  dedupe by event ID (replay). A missing/empty secret must fail closed.
- Never trust webhook payload amounts/status without re-fetching from the provider API when money is involved.
- Outbound webhooks to user URLs = SSRF surface.

## B3. Payments and in-app purchases

- Price, currency, discount and quantity come from the server catalog; the client sends only product IDs.
- Order fulfillment happens on verified server events (Stripe webhook / PaymentIntent status), not on a client
  "success" redirect.
- **Apple IAP / StoreKit 2**: verify signed transactions (JWS) server-side (App Store Server API / library) or at least
  on-device with `VerificationResult.verified`; never unlock based on a `UserDefaults` flag; handle refunds/revocation
  via App Store Server Notifications V2. **Google Play Billing**: verify purchase tokens with the Play Developer API
  server-side and acknowledge; RTDN for revocations. Entitlements for server content must be enforced by the server.
- Never ship payment secret keys in clients; publishable keys only.

## B4. Firebase

- **Firestore / Realtime DB / Storage rules** are the authorization layer. Red flags:
  - `allow read, write: if true;` / `".read": true` / `".write": true` → anyone on the internet (critical).
  - `if request.time < timestamp.date(...)` → test mode, open until a date (critical).
  - `if request.auth != null` alone → *any* signed-in user (anonymous auth or open sign-up makes this anyone) can
    read/write *all* documents (high unless the data is truly shared).
  - Writes without field validation → users can set `role: "admin"`, `balance`, `ownerId` on their own doc.
  - `get()`/`exists()`-based role checks reading documents the user can write themselves.
  - Storage rules allowing any path, no size/content-type limits.
- Good pattern: `allow read, update, delete: if request.auth.uid == resource.data.ownerId;`
  `allow create: if request.auth.uid == request.resource.data.ownerId && request.resource.data.keys().hasOnly([...]);`
  Admin/role claims via **custom claims** set by the Admin SDK (`request.auth.token.admin == true`).
- **App Check** enforced for Firestore/Storage/Functions to reduce scripted abuse (defense in depth, not authz).
- Callable/HTTP Cloud Functions: check `context.auth` / verify ID tokens; validate input; don't trust `data.uid`.
- Web `apiKey` in config is public by design (info) — restrict it in Google Cloud console (HTTP referrer / app
  restrictions, API restrictions).
- Admin SDK service-account JSON in a client or repo → critical.

## B5. Supabase / PostgREST / Postgres

- Every table/view in exposed schemas (`public` by default) needs **RLS enabled** *and* policies; without RLS, the
  public `anon` key can read/write it via the REST API (critical).
- `service_role` key bypasses RLS: server-side only; in a client, repo, or mobile bundle → critical. Decode JWTs to check
  `role` (the scanner does this).
- Policy pitfalls: `using (true)`; `with check` missing on insert/update (users insert rows owned by others);
  policies using `auth.jwt() -> 'user_metadata'` (user-editable!) for roles — use `app_metadata`; views bypass RLS
  unless `security_invoker = true`; `security definer` functions exposed via RPC without checks; storage buckets public.
- Good pattern: `alter table t enable row level security;`
  `create policy "owner read" on t for select using (auth.uid() = user_id);`
  `create policy "owner write" on t for insert with check (auth.uid() = user_id);`
- Edge Functions: verify the JWT (`verify_jwt` on), CORS allowlist, secrets via `supabase secrets`.

## B6. Server-side data layer

- DB users least-privileged (app user cannot `DROP`, cannot read other schemas); migrations run with a separate role.
- Connection strings and credentials from a secret manager; TLS to the DB when crossing networks.
- Backups encrypted, access-restricted; PII columns minimized.
- Caches (Redis) not exposed publicly, auth enabled; cache keys include user/tenant.
- Object storage buckets private by default; signed URLs short-lived.

## B7. Email, SMS and notifications

- Rate limits per recipient and per sender (SMS pumping fraud costs money).
- No user-controlled headers; templates escape user data; links use a configured base URL (not the `Host` header).
- Push notification payloads don't contain sensitive data (visible on lock screen).
