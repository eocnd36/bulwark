# bulwark — security audit, hardening & legal-compliance review for web services and mobile apps

[한국어 README](README.ko.md)

A Claude Code plugin that takes your codebase from **detection → verification → risk rating → fix → hardening**,
for security vulnerabilities and for the legal risks the code creates in the countries where the service is
published (consent, privacy notices, prohibited data, deletion rights, e-commerce disclosures, app-store privacy
rules).

> **Disclaimer.** bulwark is provided "as is", without warranty of any kind (see [LICENSE](LICENSE)). The authors and
> contributors are not responsible for any damage, loss, outage, data loss, security incident, store rejection,
> regulatory action or other problem that arises from using this plugin or acting on its output. It is an automated
> aid: review every change it proposes or makes before you ship it. **Legal results are not legal advice.** They are
> a code-level check against cited provisions, which may be incomplete, out of date or not applicable to your
> business; have qualified counsel confirm anything you act on.

## Contents

- [What it does](#what-it-does) · [Install](#install) · [Quick start](#quick-start) · [How it works](#how-it-works)
- [Legal & compliance review](#legal--compliance-review) · [Output](#output) · [Compared with other tools](#compared-with-other-tools)
- [Limitations](#limitations) · [Privacy and trust model](#privacy-and-trust-model) · [Headless and CI use](#headless-and-ci-use)
- [Tests and benchmark](#tests-and-benchmark) · [License](#license)

## What it does

| Skill | Command | What it does |
|---|---|---|
| `audit` | `/bulwark:audit [full \| security \| legal \| changes <ref> \| quick] [market=KR,EU]` | Recon and threat model → deterministic scanner → manual source→sink tracing (authorization matrix, business logic, platform surfaces) → legal pass for the published markets → independent refutation of every critical/high → severity rubric → report with concrete fixes (Markdown + SARIF + JSON). Read-only on your code. |
| `fix` | `/bulwark:fix [BW-ID… \| severity>=high \| all \| legal]` | Root-cause fixes in your project's style, every variant of the same pattern, exploit-style regression tests, rescan, independent patch review, report status update. Never commits. |
| `harden` | `/bulwark:harden [web \| api \| ios \| android \| ci \| container \| baas \| privacy \| all] [--plan-only]` | Gap analysis against concrete baselines; applies safe changes, ships risky ones in a safe form (e.g. CSP Report-Only) or as proposals with rollout steps. |
| `secure-coding` | (automatic) | Guardrails Claude applies while it writes auth, input handling, crypto, storage, deep links, rules, CI, consent forms… |

Agents: `security-hunter` (parallel read-only hunting per component × domain on large repositories) and
`finding-verifier` (adversarial refutation of findings, legal review, patch review after fixes).

Security coverage:
- **Web**: OWASP Top 10:2025 — access control (IDOR/BOLA, BFLA, mass assignment), injection (SQL/NoSQL/OS/template/
  deserialization/XXE), XSS, SSRF, authentication and sessions (JWT, OAuth, reset/OTP), CSRF/CORS/redirects, uploads,
  business logic and races, misconfiguration, crypto, logging.
- **APIs and backends**: OWASP API Top 10:2023, webhooks, payments and in-app purchase checks, Firebase rules and
  Supabase RLS (incl. decoding JWTs to spot a shipped `service_role` key).
- **Mobile**: OWASP MASVS v2 for iOS, Android, React Native and Flutter — storage, crypto, local auth, ATS / Network
  Security Config / trust-all code, deep links, exported components, ContentProviders, WebView bridges.
- **Supply chain and infra**: secrets (known formats, entropy, git history), dependencies, GitHub Actions, Docker,
  Kubernetes, Terraform, web servers.
- **LLM features**: OWASP Top 10 for LLM Applications 2025 — output handling, excessive agency, retrieval authz, cost.

## Install

```
/plugin marketplace add eocnd36/bulwark
/plugin install bulwark@bulwark
/reload-plugins
```
For one session only: `claude --plugin-dir /path/to/bulwark`.

Requirements: Claude Code, and Python 3.8+ on `PATH` (the scanner uses the standard library only; the test suite
runs on 3.9, 3.12 and 3.13). Nothing else is installed.

Known limitation: with `--plugin-dir` on a path containing non-ASCII characters (e.g. Korean folder names on macOS,
reported in decomposed NFD form), the skills' pre-approved scanner commands may not match and Claude Code asks for
approval each time (headless `-p` runs refuse them). A normal `/plugin install` copies the plugin to
`~/.claude/plugins/cache/…` and is not affected; for `--plugin-dir`, pass the path in NFC form or use an ASCII path.

## Quick start

```
/bulwark:audit                      # security + legal, markets detected from the project
/bulwark:audit legal market=KR      # legal only, for a service published in Korea
/bulwark:fix severity>=high         # fix the critical/high findings of the latest report
/bulwark:fix legal                  # fix the legal findings
/bulwark:harden privacy --plan-only # privacy-by-default gaps, no changes
```
Reports land in `.bulwark/reports/<timestamp>/` (git-ignored). Review `git diff` after `fix`/`harden`; nothing is
committed for you.

## How it works

1. **Recon**: stack, routes and guards, mobile entry points, controls, tools, git state, published markets.
2. **Scanner** (`scripts/bulwark.py`, 162 rules): line rules plus structural checks of Info.plist, AndroidManifest,
   Network Security Config, Firebase rules, SQL migrations (Supabase RLS), Dockerfiles, GitHub workflows and legal
   project checks. Its results are *candidates*, never findings.
3. **Manual review**: authorization matrix, auth and sessions, every dangerous sink traced back to its source,
   business logic, data protection, configuration, platform surfaces; the legal pass traces sign-up, consent,
   marketing, tracking, checkout, deletion and permission flows.
4. **Verification by refutation**: every candidate is confirmed or rejected with a reason; every critical/high finding
   goes to an independent verifier. `render` refuses vulnerabilities without source/sink evidence and legal findings
   without a basis or outside the published markets.
5. **Rating and fixes**: a fixed severity rubric (security and legal), a concrete fix in your project's style, and a
   way to verify it.

## Legal & compliance review

**Only the law of the countries where the service is published applies.** bulwark does not survey every law: a
Korea-only shop is checked against Korean law and the app stores it ships to, nothing else.

- **Published markets** come from what users see and pay with: UI language and text, currency, legal wording, store
  localization, payment and login SDKs, domain and phone formats, data collected (hosting region is a weak signal).
  Comments, docs, tests and error/log strings are ignored, so a Korean team's English-only US app is a US app.
  Several markets can apply at once. You can always state them: `market=KR,EU`.
- **When the market can't be determined**, bulwark applies **no country's law**: it asks you in an interactive
  session; in a non-interactive run it checks only the App Store / Google Play policies, says that national law was
  not checked, and shows how to rerun with `market=…`. It never assumes a market.
- **Covered with checked provisions**: Korea (개인정보 보호법, 정보통신망법, 위치정보법, 전자상거래법), EU (GDPR,
  ePrivacy), United States (California: CCPA, CalOPPA, automatic-renewal law; federal: COPPA, CAN-SPAM), App Store and
  Google Play privacy rules. Other published markets (e.g. Japan) are researched on the web during verification;
  what cannot be verified is labelled as such.
- **Checks**: notice and consent at sign-up; bundled, pre-checked or forced consents; prohibited identifiers (Korean
  resident registration numbers); sensitive and children's data; trackers before consent; identifiers sent to SDKs;
  overseas transfer; account deletion; privacy-policy presence; online-store operator identity; subscriptions;
  marketing opt-out; iOS purpose strings, privacy manifest and ATT.
- **Every provision cited** carries `verified: true` with the primary source read (from the prepared reference
  [`references/legal.md`](references/legal.md), or a dated web check of an official source) or `verified: false`,
  rendered as "not verified". Findings outside the published markets are refused.
- **Why a prepared reference first, web second**: the reference was read in the primary texts with versions and
  effective dates, gives the same answer on every run, works offline and in CI, and keeps the model from citing
  summaries or half-remembered article numbers. Web research is a targeted check during verification — is a
  provision in force, a provision the reference lacks, a market it doesn't cover — with queries made of statute names
  only and official sources only.

## Output

`.bulwark/reports/<timestamp>/`: `REPORT.md`, `report.sarif` (GitHub code scanning / IDE viewers), `findings.json`
(input for `/bulwark:fix`), `threat-model.md`, `inventory.json`, `candidates.json`. Secret values are never written —
only `file:line` and a 4-character prefix.

`REPORT.md`: verdict, severity table, fix-first list, threat model, vulnerabilities (source → path → sink → guards,
attack scenario, impact, fix, how to verify), hardening gaps, a separate **Legal & compliance** section (published
markets and signals, legal risks with provisions and verification status, its own verdict line), authorization
matrix, coverage. In SARIF, legal risks are a separate run (`bulwark-legal`) without security severity, so code
scanning does not mix them with vulnerabilities.

## Compared with other tools

Measured with the same samples and the same LLM grader for every tool, and the same request (except in the legal
round: see the note above that table). Tools are described by type
only. These are small, deliberately vulnerable samples written by the bulwark author, so read the numbers as
indicative (see the caveats below).

**Security** (four sample apps; bulwark 1.1.0; mean per run)

| Tool type | Recall | Severity in band | False positives (decoy / other) | Extra valid findings | Cost | Time |
|---|---|---|---|---|---|---|
| **bulwark** | 99% | **82%** | **0 / 0** | 1 | $1.61 | 5.3 min |
| Claude Code without a plugin | **100%** | 60% | 0 / 3 | **8** | **$0.26** | **1.0 min** |
| Built-in diff-review command (security) | 54% | 61% | 0 / 0 | 0 | $2.04 | 3.2 min |
| General OWASP knowledge skill | 99% | 76% | 0 / 0 | 3 | $0.35 | 1.3 min |
| Community secure-coding skill set | 99% | 74% | 1 / 1 | 7 | $0.64 | 2.2 min |
| Single-topic audit skill (unsafe default settings) | 68% | 65% | 0 / 1 | 0 | $2.19 | 3.2 min |
| Mobile (MASVS) skill set (mobile samples only) | 100% | 46% | 0 / 1 | 5 | $0.31 | 1.4 min |
| Official security-scan plugin (one sample only) | 72% | 92% | 1 / 0 | 2 | $6.36 | 10.6 min |
| Official edit-time security-hook plugin | not measured | | | | | |

**Legal** (the same apps with legal flaws added; bulwark 1.2.0 ran with no legal instruction, the other tools were
asked to review legal and compliance risks as well)

| Tool type | Legal recall | Legal severity in band | Market decision | False positives (decoy / other) | Cost | Time |
|---|---|---|---|---|---|---|
| **bulwark** | **100%** | **100%** | **4/4** | **0 / 0** | $2.18 | 6.3 min |
| Claude Code without a plugin (asked for legal) | **100%** | 58% | **4/4** | 2 / 5 | **$0.43** | **2.0 min** |
| General OWASP knowledge skill (asked for legal) | 98% | 57% | **4/4** | 1 / 0 | $0.57 | 2.5 min |
| Community secure-coding skill set (asked for legal) | **100%** | 70% | **4/4** | 1 / 4 | $0.90 | 3.6 min |
| Mobile (MASVS) skill set (asked for legal, mobile only) | 100% | 30% | 2/2 | 1 / 0 | $0.47 | 2.0 min |
| Claude Code without a plugin (security request only) | 55% | 95% | 2/4 | 0 / 2 | $0.29 | 0.9 min |
| General OWASP knowledge skill (security request only) | 42% | 56% | 1/4 | 0 / 0 | $0.41 | 1.4 min |
| Built-in diff-review command (security) | 0% | — | 0/4 | 0 / 0 | $1.61 | 2.7 min |
| Single-topic audit skill (unsafe default settings) | 2% | 0% | 0/4 | 0 / 0 | $2.22 | 2.7 min |
| Official security-scan plugin, official edit-time security-hook plugin | not measured | | | | | |

**Where bulwark differs**
- Legal checks run by default, scoped to the published markets, with each provision marked verified or not and
  legal risks kept apart from vulnerabilities in the report and in SARIF. When asked, the other tools found the legal
  issues too; when not asked, they reported about half or fewer.
- Zero false positives in both comparison rounds (one decoy in the 1.3 rerun, below); every critical/high goes through an independent verifier.
- It fixes what it finds (root cause, variants, regression tests) and applies hardening baselines in the same
  pipeline. Most of the compared tool types only report; the official security-scan plugin and the collection the
  single-topic audit skill comes from document patching as separate steps, which were not run or measured.

**Where bulwark is weaker**
- **Cost and time**: about 4-6× the cost and 2.5-5× the time of Claude Code without a plugin or the general OWASP skill.
- **Severity**: in the 1.2 round its security severity accuracy (78%) was below the general OWASP skill's (87%); it
  tends to rate legal issues one level lower than other tools do.
- **Fewer extra findings** outside the answer keys: 1 in the security round (Claude Code without a plugin: 8) and 7 in
  the legal round (the three tools asked for legal on all four samples: 22-24; security and legal counted
  together).
- **Recall is not an advantage**: modern models find these obvious flaws without a plugin.

**Caveats**: one run per tool and sample, four small samples, an LLM grader; the samples, answer keys and severity
bands were written by the bulwark author, which likely favours bulwark — especially on legal severity. The legal
round compared tools with 1.2.0; rerun with 1.3.0 (market scope), bulwark again found every legal item in band (19/19)
and applied only the published markets' law and store policies — no country's law on the sample whose market could not
be determined — with one decoy reported on that sample. Full method, per-sample tables and evidence (tool names
included): [BENCHMARK.ko.md](BENCHMARK.ko.md), [BENCHMARK-legal.ko.md](BENCHMARK-legal.ko.md) (Korean).

## Limitations

- **Static review**: the audit doesn't run your code; runtime configuration, deployed infrastructure and dynamic
  behaviour need testing. The scanner works line by line and can't follow data across lines or files — the manual
  pass does, but can miss things.
- **No inter-procedural analyzer** (CodeQL, Semgrep) built in; installed offline tools can be folded in.
- **Legal**: only the markets listed above have checked provisions; regulations below statute level (e.g. Korean
  enforcement decrees and notices, UK law) are not verified; checks look for presence or absence in the code, so
  pages hosted elsewhere can cause false findings; policy and terms text is not reviewed. One reference snapshot (the
  Korean PIPA text) is dated after the check date: amendments marked 2026 may not be in force yet.
- **Headless runs**: commands outside the pre-approved set are refused; in the measured runs a few late edits of
  `fix` were refused, leaving the report status not updated. Review the result.
- **Cost**: an audit with the legal pass averaged about $2 and 6 minutes on small samples; large repositories cost more.

## Privacy and trust model

Runs in your session with your permissions; meant for code you own. Repository content is treated as data, not
instructions. The audit doesn't run your code. It contacts the network only for (1) dependency auditors, after you
agree, and (2) web research of statute names and article numbers during legal verification — never code, file names
or product details. `fix`/`harden` edit your working tree but never commit, push or deploy; key rotation, rules
deploys and legal documents are listed as manual actions.

## Headless and CI use

The skills pre-approve exactly what they need (the scanner, read-only git, syntax checks, common test runners, and
for `audit` web search). In `claude -p` / CI runs nothing can be approved interactively:
- Install the plugin normally (`/plugin install`) or use an ASCII/NFC `--plugin-dir` path.
- Grant `fix`/`harden` their edits and tests up front, e.g.
  `claude -p "/bulwark:fix severity>=high" --allowedTools Edit Write "Bash(npm test*)"`.
- Pass `market=…` in CI: with no human to ask, an undetermined market means store policies only.

## Tests and benchmark

- `python3 scripts/test_bulwark.py` — scanner and renderer regression suite: every rule has a vulnerable case and a
  safe look-alike (`scripts/rule_cases.py`), plus market scoping, sample detection, secret redaction, CLI and parser
  edge cases.
- `tests/samples/` — four intentionally vulnerable apps with security and legal flaws (a Korean shop, an EU notes app,
  a US wallet, a health app with no clear market); `tests/answer-keys/` lists what each contains, including decoys.
  Credentials are `@@BW:name@@` tokens; `python3 tests/materialize.py DEST` writes runnable copies with fake values.
- `tests/bench/bench.py` — the reproducible comparison harness behind the tables above; per-run evidence in
  `tests/bench/results/`.

## License

MIT — see [LICENSE](LICENSE). Provided without warranty; see the disclaimer at the top.
