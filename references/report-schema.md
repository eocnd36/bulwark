# findings.json schema (input to `bulwark.py render`)

`render` validates this file and refuses to produce a report when a vulnerability lacks evidence or a scenario, or a
legal finding lacks jurisdictions, a legal basis or observed evidence.
Write prose fields in the **user's language**; keep `id`, enums, CWE and standard tags in English.

```json
{
  "meta": {
    "target": "shoplite (web API + EJS frontend)",
    "date": "2026-11-22",
    "mode": "full | changes | quick",
    "commit": "a1b2c3d4e5f6 (dirty)",
    "stack": ["Express", "SQLite", "EJS", "JWT"],
    "summary": "2-4 sentences: overall posture and the one thing to do first.",
    "threat_model": "Markdown: assets, actors, trust boundaries, entry points, top abuse cases.",
    "authz_matrix": [
      {"method": "GET", "endpoint": "/api/orders/:id", "authn": "requireAuth", "authz": "NONE (no owner check)", "notes": "BW-003"}
    ],
    "coverage": {
      "scanned": ["routes/ (all)", "lib/", "views/", ".github/workflows/"],
      "excluded": [{"path": "node_modules/", "reason": "third-party"}],
      "tools": [{"name": "bulwark scan", "status": "ran: 41 candidates"}, {"name": "npm audit", "status": "not run: user declined network"}],
      "not_covered": ["Runtime config of the production reverse proxy", "Dynamic testing"],
      "candidates_total": 41, "candidates_confirmed": 23, "candidates_rejected": 18
    }
  },
  "findings": [
    {
      "id": "BW-001",
      "kind": "vulnerability",
      "title": "Unauthenticated SQL injection in product search",
      "severity": "critical",
      "confidence": "high",
      "cwe": "CWE-89",
      "standards": ["A05:2025", "API8:2023"],
      "location": {"file": "routes/api.js", "line": 13, "symbol": "GET /api/products"},
      "evidence": {
        "source": "routes/api.js:12 `req.query.q` — any anonymous client",
        "path": "routes/api.js:12 → :13 template literal",
        "sink": "routes/api.js:13 `db.all(`SELECT ... LIKE '%${q}%'`)`",
        "guards": "No validation; route registered without auth (server.js:15); sqlite3 binds only `?` params — none used."
      },
      "scenario": "GET /api/products?q=' UNION SELECT id,email,password FROM users-- returns every user's email and password hash.",
      "impact": "Full read of the database (users, orders, addresses); with stacked writes, data tampering.",
      "verification": "finding-verifier (reachability/defenses/impact): TRUE_POSITIVE, critical — route public at server.js:15, no binding.",
      "fix": "Markdown with the concrete code change in the project's style, e.g. `db.all('SELECT id,name,price FROM products WHERE name LIKE ?', [`%${q}%`], ...)`.",
      "verify": "Regression test: q=\"' OR 1=1--\" returns 0 rows; scanner rule sql-js-template no longer fires.",
      "related": ["BW-014"],
      "status": "open",
      "fix_note": ""
    }
  ]
}
```

Field rules
- `id`: `BW-NNN`, stable within a report; `fix` keeps IDs and updates `status`/`fix_note`.
- `kind`: `vulnerability` (needs `evidence.source`, `evidence.sink`, `scenario`; never `info`), `hardening`, or
  `legal` (see below). Legal risks render in their own section and in a separate SARIF run (`bulwark-legal`).
- Legal findings (`kind: "legal"`, rubric and catalog in legal.md): `jurisdictions` (e.g. `["KR"]`, `["APPLE"]`),
  `legal_basis`: `[{"law": "개인정보 보호법", "provision": "제22조제1항제7호", "jurisdiction": "KR", "verified": true,
  "source": "https://…", "checked_via": "reference|web", "checked": "YYYY-MM-DD (web)", "note": ""}]` —
  `verified: true` requires the source URL (legal.md §6, or a primary source read on the web per legal.md §8, which
  also needs `checked`), otherwise `false` (rendered as "not verified"); `evidence.observed` (file:line of what the
  product does) and `evidence.requirement`; `exposure` (sanction or store consequence). When any legal finding
  exists, `meta.jurisdiction` is required:
  `{"decision": "determined|specified|undetermined", "markets": ["KR"], "applied": ["KR"], "not_covered": [],
  "platforms": [], "signals": ["KR · currency · file:line …"]}`. Every finding's `jurisdictions` and every basis's
  `jurisdiction` must be a published market (`markets`/`applied`) or a shipped store (`platforms`); with
  `undetermined`, only `platforms`. `render` refuses anything else.
- Evidence model (optional; 1.4+, older reports stay valid — see severity-and-verification.md §1b):
  `evidence_type`: source_trace (default) | effective_config | contract | observed_record | cross_artifact — anything but
  source_trace needs `evidence.observed` instead of source/sink; `evidence_status`: confirmed_code |
  confirmed_configuration | confirmed_record | needs_runtime (`needs_runtime` = potential severity, own report section,
  no verification required, not a blocker, SARIF note; a `contract` cannot be `confirmed_code`);
  `checks`: `[{"control", "verdict": "fail|pass|needs_runtime|not_reviewed", "severity", "evidence"}]` for several
  controls under one root cause.
- `verification_mode` (optional): independent_agent | same_model_refutation | unavailable. Anything but
  independent_agent on an open critical/high finding makes the report a draft (title, verdict, SARIF warning).
- `meta.audit_date` (YYYY-MM-DD; defaults to `meta.date`) is the date the law is checked against. `legal_basis`
  entries may carry `effective_from`, `effective_to`, `retrieved_at` (YYYY-MM-DD) and `source_type` (statute |
  enforcement_decree | regulation | guideline | store_policy | license | case_law); a verified basis whose version is
  not in force on the audit date is refused. Licenses use `jurisdictions: ["LICENSE"]`.
- `meta.coverage.scanner`: `{"status": "ran|not_run|failed", "reason"}` (reason required unless it ran);
  `meta.coverage.control_reviews`: `[{"control", "verdict": "pass|rejected|not_reviewed|conditional", "evidence"}]` —
  controls examined and found fine, rejected look-alikes, conditional items. `meta.jurisdiction.platform_evidence`:
  `{"APPLE": "code|store-listing"}` (code alone → store rules apply only if distributed).
- When validation fails, `render` writes `REPORT.draft.md` (with the errors) and no `REPORT.md`/SARIF.
- `verification`: required for critical/high vulnerabilities and legal findings — the independent `finding-verifier` verdict and its
  decisive reasoning. `render` refuses a report without it.
- `severity`: critical | high | medium | low | info (info only for hardening/context).
- `confidence`: high | medium | low.
- `status`: open | fixed | needs-manual (e.g. key rotation, rules deploy) | accepted-risk | false-positive.
- `location.file` is repo-relative; `line` is the sink (or the route line for missing authz).
- Never include a secret value anywhere — reference file:line and a 4-char prefix at most.
