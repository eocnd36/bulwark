# Changelog

## 1.4.0

Codex support
- The repository is also a Codex plugin: `.codex-plugin/plugin.json` and a Codex marketplace in
  `.agents/plugins/marketplace.json` (`codex plugin marketplace add eocnd36/bulwark`, then `codex plugin add
  bulwark@bulwark`). Skills, scanner and references are shared with Claude Code; the Claude Code install is unchanged.
- `references/hosts.md` lists what differs per host (plugin root, permissions, subagents, asking the user, web search)
  and the fallback when a capability is missing. Each skill points to it.
- `bulwark.py codex-agents [--install | --project | --out DIR]` generates Codex custom agents
  (`bulwark-finding-verifier`, `bulwark-security-hunter`) from `agents/*.md`, so the agent instructions stay in one place.

Evidence and verification
- Findings can record how they are known: `evidence_type` (source_trace, effective_config, contract, observed_record,
  cross_artifact) and `evidence_status` (confirmed_code, confirmed_configuration, confirmed_record, needs_runtime).
  Explicit production settings can be reported as configuration weaknesses; declarations without code go to a
  "Needs runtime confirmation" section that does not count toward the verdict and is uploaded to SARIF as notes.
- `checks` lists several controls under one root cause, each with its own verdict and severity.
- `verification_mode` (independent_agent, same_model_refutation, unavailable): reports whose critical/high findings were
  not refuted by an independent agent are titled drafts, and those results become SARIF warnings.
- `meta.coverage.scanner` (ran / not_run / failed + reason) and `meta.coverage.control_reviews` (passed, rejected,
  conditional controls). When `render` refuses a findings file it now keeps the work in `REPORT.draft.md`.
- All new fields are optional; reports from 1.3 render as before.

Scanner
- Structured configuration checks (JSON, YAML, INI, TOML, .properties, .env, web-server .conf): password minimum
  length, access/refresh/session/reset lifetimes with units (ISO 8601, `24h`, unit-in-key), refresh rotation,
  revocation on password change, reusable reset credentials, privileged MFA, cookie flags, minimum TLS, HSTS, CSP,
  framing, credentialed CORS, public caching of personal responses, production debug, public storage (customer data
  vs public assets), backup encryption, release signature checks and gates, unauthenticated consoles, `expiry: 0`.
  Each lead records the key, value, unit and baseline; passing controls are listed in `passed_checks`; QA/dev/local
  files are marked `environment: non-production`.
- `legal-notice-field-gap`: personal-data categories collected (forms, data registers, user tables) that the privacy
  notice does not name, with the fields, where they are collected and the notice's limiting line. Field names only.
- `license-notice-missing` and `license-copyleft-review` for third-party license inventories (jurisdiction `LICENSE`,
  not scoped by market).
- `platform_evidence`: app code alone doesn't prove store distribution; store rules stay conditional until a listing
  (fastlane metadata, store URLs) is found.
- 192 rules, each with a vulnerable case and a safe look-alike. Configuration checks skip npm `publishConfig`,
  log/audit/retention lifetimes, wildcard-subdomain CORS origins and `style-src`-only inline styles.

Legal
- Provisions must be in force on the audit date: `legal_basis` takes `effective_from`, `effective_to`, `retrieved_at`
  and `source_type`, and `render` refuses a verified basis from a version not in force on `meta.audit_date`.
  `references/legal.md` now cites the PIPA version in force (MST 283839, 2026-09-11 – 2027-03-08); the cited articles
  were compared with the next version and are identical.
- New verified provisions: 개인정보 보호법 29, 35, 38 and 시행령 31(1); 전자상거래법 17(3), 18(2), 18(9), 21-4; 전자상거래법
  시행령 27-3; 약관법 6, 7, 10. Not covered: minors' contracts under the Civil Code and endorsement/review labelling
  under 표시·광고법 (leads only, `verified: false`). A `policy-docs` option compares the privacy notice, terms and refund/review rules with the code
  and records.
- Legal severity now spells out what raises or lowers a rating (actual processing or refused rights vs form and
  notice defects, scale, sensitivity, certainty) instead of raising categories wholesale.

Docs and benchmark
- README and README.ko.md rewritten in plainer prose, with Codex installation, first run and limitations.
- `tests/bench` grades how each item was reported (`found_as`) and counts strict (confirmed) and broad hits
  separately; the harness documents the experiment design (separate tracks, public answer keys = regression only).
- 1.4 regression run on the public samples (not a blind benchmark; BENCHMARK-legal.ko.md §6.6): security severity
  in band 100/72/86/92%, legal 7/7, 4/4, 5/5; the Android sample's first run dropped to 1.5/3 legal (a lead rejected
  because its counterpart *might* exist outside the repo), which led to the rule that rejection needs evidence;
  the rerun found 3/3.
- Codex custom agents are generated with `sandbox_mode = "read-only"` (a request; Codex may apply the session's sandbox
  instead) and instructions that forbid modifying anything.
- The 1.4 changes were prompted by an external review that applied the skills on another host without the scanner or
  subagents; its results are not bulwark plugin measurements and are not used in the comparison tables.

## 1.3.0

Legal scope: only the published markets' law
- The legal review applies only the law of the countries where the service is published (plus the policies of the
  app stores it ships to). Other countries' laws are not checked or reported.
- `inventory`/`scan --market KR,EU` lets the user state the markets; otherwise they come from the signals. The
  scanner withholds legal leads outside the markets (`jurisdiction.legal_leads_out_of_scope` counts them) and
  narrows each kept lead's `jurisdictions`.
- When no market can be determined, no country's law is applied (it was: assume the EU baseline). Interactive runs ask
  for the markets; non-interactive runs check store policies only and say how to rerun.
- `meta.jurisdiction` is now `{decision: determined|specified|undetermined, markets, applied, not_covered,
  platforms}`; `render` refuses legal findings, and `legal_basis` entries (each now names its `jurisdiction`), outside
  the published markets/stores.
- Web research during verification (audit gains WebSearch/WebFetch): for provisions' effective status, provisions
  missing from `references/legal.md`, and published markets it doesn't cover. Queries carry statute names only;
  only primary sources count; a web-verified basis needs `checked_via: "web"` and a `checked` date; failures stay
  `verified: false`. `references/legal.md` §8 sets the division of labour.
- Tests for no signals, several markets, a specified market, out-of-scope findings and citations, web-verified and
  failed-search bases. Android answer key updated for the undetermined-market behaviour.

Docs
- README rewritten for release (English) plus README.ko.md: install to limitations, a liability disclaimer and a
  "not legal advice" notice, and a comparison with other tool types by type only, using measured values.

## 1.2.0

Legal & compliance review
- New finding kind `legal`, reported in its own REPORT.md section (with a jurisdiction block and a "not legal advice"
  note), its own verdict line and severity column, and a separate SARIF run (`bulwark-legal`). `render` requires
  `jurisdictions`, `legal_basis` entries (`verified: true` only with a source URL), `evidence.observed`, verification
  for critical/high, and `meta.jurisdiction` (determined, or assumed with the assumption written down).
- Jurisdiction from user-facing signals (UI language and text, currency, legal wording, store localization,
  payment/login SDKs, domain/phone format, data collected; hosting region as a weak signal). Comments, docs and tests
  are ignored. Covered: KR, EU, UK (provisions not verified), US / US-CA; JP and CN are detected and reported as not
  covered. Platforms: App Store and Google Play policies.
- 20 new rules: 10 line rules (pre-checked/default-on consent, bundled consent, 주민등록번호, trackers without a
  consent gate, identifiers sent to SDKs, health data, location, auto-renewal, service refused without optional
  consent) and 10 project checks (sign-up without notice, no account deletion, no privacy policy, KR store without
  operator identity, iOS privacy manifest / purpose strings / ATT, marketing mail without opt-out, no age gate, KR
  overseas transfer). Each has a vulnerable case and a decoy. Candidates carry `jurisdictions` and `applies`.
- `references/legal.md`: jurisdiction method, legal severity rubric, refutation standard, check catalog, fix patterns,
  and the provisions checked against primary sources (KR statutes via the legalize-kr mirror of law.go.kr with
  version and effective date; EUR-Lex; California leginfo; Cornell LII; Apple and Google policy pages), plus what was
  not verified or not covered.
- Sign-up detection covers React Native/`.js` and Android layout XML and ignores login pages that only link to
  sign-up; error and log strings never count as a market signal; legal results carry no security severity in SARIF;
  scoped scans report `legal_project_checks: skipped`.
- Skills: `audit` modes `security` and `legal` (full = both) and a legal step; `fix legal` / `--with-legal`;
  `harden privacy`; `secure-coding` privacy guardrails; verifier `legal-review` mode; hunter legal domain.
- Samples: each app now also targets a market (KR shop, EU notes app, US wallet, health app with no clear market) and
  carries legal flaws and legal decoys; answer keys have legal tables. `tests/bench` grades legal items and the
  jurisdiction decision separately (`BENCHMARK-legal.ko.md`).

## 1.1.0

Scanner
- All 142 rules are tested with a vulnerable case and a safe look-alike (141 in `scripts/rule_cases.py`, plus
  `env-file-tracked`, which needs git, in its own test); a test fails if a rule is added without cases.
- Fixed misses: CORS `origin: '*'`, `import xml.etree…` + `ET.fromstring`, Kotlin `HostnameVerifier { _, _ -> true }`,
  nginx `autoindex` in any `*.conf`, unconditional and multi-line Firestore `allow` statements.
- Fixed false positives: PyJWT `jwt.decode(..., algorithms=[...])` (new JS-only `jwt-decode-js` rule), parameter-bound
  SQL with interpolated values, `${{ }}` in workflow `env:` mappings, constant-template `render_template_string`,
  multi-line Firestore ownership checks, `localOnly` pasteboard writes, WebView file access set to `false`.
- Secret values are redacted in every candidate's snippet, whichever rule flagged the line (known key formats,
  JWTs, quoted credential-like values, Dockerfile `ENV`/`ARG` values), and every key on a line is reported.
- `--changed` scans read all SQL migrations for the RLS cross-check (no false "no RLS" when RLS is enabled in an
  unchanged migration).
- A validation/sanitizer call on the same line keeps the lead but lowers its confidence and says so.
- `scan --changed REF` stops with an error when REF is not a commit (an empty diff no longer looks clean).
- `inventory` no longer crashes on Django `path()` routes; virtualenvs are skipped by `pyvenv.cfg`, so first-party
  `env/` and Xcode `Packages/` folders are scanned.
- `render` reports malformed `findings.json` shapes as validation errors instead of a traceback; findings with
  `status: fixed` are left out of the SARIF so code scanning closes their alerts.
- New `init` and `latest` subcommands; `scan --out` prints a one-line-per-candidate summary.

Skills and agents
- Subagents run in the foreground (a background completion turn dropped the skill's pre-approved tools).
- `audit` writes `findings.json` once after verification and may correct it with Edit; `render` refuses critical/high
  vulnerabilities without an independent `verification` verdict.
- `fix` and `harden` pre-approve read-only syntax checks and common test runners.
- Agents have no shell; diffs and git facts are passed in their prompts.
- Severity precedents for hard-coded secrets ("looks fake" is not a reason to downgrade) and debuggable builds.

Tests, samples, benchmark
- Samples store credentials as `@@BW:` tokens; `tests/materialize.py` fills in fake values at run time (nothing
  credential-shaped is committed) and refuses to write inside the repository.
- `tests/bench/bench.py` + `BENCHMARK.ko.md`: reproducible comparison with other security skills/plugins.
- Added LICENSE, icon, `.gitignore`.

## 1.0.0

- Initial release: `audit`, `fix`, `harden`, `secure-coding` skills; `security-hunter` and `finding-verifier`
  agents; stdlib scanner with Markdown/SARIF rendering; four vulnerable sample apps with answer keys.
