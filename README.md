# bulwark

Security audits, fixes and hardening for web services and mobile apps, plus a review of the legal risks the code
creates in the countries where the service is published. It runs as a plugin in Claude Code and in Codex.

[한국어 README](README.ko.md)

> **Disclaimer.** bulwark is provided "as is", without warranty of any kind (see [LICENSE](LICENSE)). The authors and
> contributors are not responsible for any damage, loss, outage, data loss, security incident, store rejection,
> regulatory action or other problem that arises from using this plugin or acting on its output. It is an automated
> aid: review every change it proposes or makes before you ship it. **Legal results are not legal advice.** They are
> a code-level check against cited provisions, which may be incomplete, out of date or not applicable to your
> business; have qualified counsel confirm anything you act on.

## Contents

[What it does](#what-it-does) · [Install in Claude Code](#install-in-claude-code) · [Install in Codex](#install-in-codex) ·
[First run](#first-run) · [How an audit works](#how-an-audit-works) · [The legal review](#the-legal-review) ·
[Reports](#reports) · [Compared with other tools](#compared-with-other-tools) · [Limitations](#limitations) ·
[Privacy and trust](#privacy-and-trust) · [Headless and CI](#headless-and-ci) · [Tests](#tests-and-benchmark) ·
[License](#license)

## What it does

| Skill | In Claude Code | What it does |
|---|---|---|
| `audit` | `/bulwark:audit [full \| security \| legal \| changes <ref> \| quick] [market=KR,EU] [policy-docs]` | Maps the attack surface, runs the scanner, traces data from source to sink, has every critical or high finding refuted by an independent verifier, rates severity and writes a report with concrete fixes. It does not change your code. |
| `fix` | `/bulwark:fix [BW-ID… \| severity>=high \| all \| legal]` | Fixes findings at the root cause in your project's style, including every variant of the pattern, adds a regression test that replays the attack, rescans and has the patch reviewed. It never commits. |
| `harden` | `/bulwark:harden [web \| api \| ios \| android \| ci \| container \| baas \| privacy \| all] [--plan-only]` | Compares the project with concrete baselines, applies the safe changes, and ships risky ones in a safe form (such as CSP Report-Only) or as a proposal with rollout steps. |
| `secure-coding` | applied automatically | Rules the model follows while it writes auth, input handling, crypto, storage, deep links, rules files, CI or consent forms. |

Two agents support the skills: `security-hunter` searches one component and one domain at a time on large
repositories, and `finding-verifier` tries to disprove findings and reviews patches.

On the security side it covers the OWASP Top 10:2025 for web apps, the API Top 10:2023, webhooks, payments and
in-app purchase checks, Firebase rules and Supabase RLS (it decodes JWTs to spot a shipped `service_role` key),
MASVS v2 for iOS, Android, React Native and Flutter, secrets in files and git history, dependencies, GitHub Actions,
Docker, Kubernetes, Terraform, web-server configuration, and the OWASP Top 10 for LLM applications.

## Install in Claude Code

```
/plugin marketplace add eocnd36/bulwark
/plugin install bulwark@bulwark
/reload-plugins
```

To try it for one session without installing, start Claude Code with `claude --plugin-dir /path/to/bulwark`.

You need Python 3.8 or later on `PATH`. The scanner uses only the standard library, and the test suite runs on 3.9,
3.12 and 3.13. Nothing else gets installed.

One known problem: if you use `--plugin-dir` with a path that contains non-ASCII characters (Korean folder names on
macOS, for example, which the file system reports in decomposed NFD form), the skills' pre-approved scanner commands
may not match. Claude Code then asks for approval every time, and headless `-p` runs refuse them. A normal
`/plugin install` copies the plugin to `~/.claude/plugins/cache/…` and avoids this. With `--plugin-dir`, use an
ASCII path or pass it in NFC form.

## Install in Codex

The same repository is a Codex plugin marketplace. From a terminal:

```
codex plugin marketplace add eocnd36/bulwark
codex plugin add bulwark@bulwark
```

You can also run `/plugins` inside Codex and install it from the `bulwark` marketplace. Start a new session
afterwards so the skills load. Codex lists them as `bulwark:audit`, `bulwark:fix`, `bulwark:harden` and
`bulwark:secure-coding`; type `$` to pick one, or ask in plain words ("use the bulwark:audit skill on this repo").

Two optional steps make Codex runs closer to Claude Code's:

1. Install the verifier and hunter as Codex custom agents, so critical and high findings can be refuted by a
   separate agent:

   ```
   python3 ~/.codex/plugins/cache/bulwark/bulwark/<version>/scripts/bulwark.py codex-agents --install
   ```

   This writes `bulwark-finding-verifier.toml` and `bulwark-security-hunter.toml` to `~/.codex/agents/`
   (`--project` writes them to `.codex/agents/` instead). They are generated from the plugin's `agents/*.md`, so
   run the command again after updating the plugin.
2. Turn on live web search if you want the legal review to check whether a provision is in force:
   `web_search = "live"` in `~/.codex/config.toml`, or start Codex with `--search`.

Reports are written under `.bulwark/` in your project, so Codex needs the `workspace-write` sandbox (its default for
local work). See [Codex differences](#codex-differences) below for what behaves differently.

## First run

```
/bulwark:audit                      # security + legal, markets detected from the project
/bulwark:audit legal market=KR      # legal only, for a service published in Korea
/bulwark:audit legal policy-docs    # also compare the privacy notice, terms and ops config with the code
/bulwark:fix severity>=high         # fix the critical and high findings of the latest report
/bulwark:fix legal                  # fix the legal findings
/bulwark:harden privacy --plan-only # list privacy-by-default gaps without changing anything
```

In Codex, write the same request in words, for example "Use bulwark:audit in legal mode with market=KR". Reports go
to `.bulwark/reports/<timestamp>/`, which is git-ignored. After `fix` or `harden`, read `git diff`; nothing is
committed for you.

## How an audit works

The audit starts with recon: the stack, routes and their guards, mobile entry points, existing security controls,
installed tools, git state and the markets the service is published in. The scanner (`scripts/bulwark.py`, 192
rules) then produces candidates. Besides line rules it parses Info.plist, AndroidManifest, Network Security Config,
Firebase rules, SQL migrations, Dockerfiles and GitHub workflows, and it reads JSON, YAML, INI, TOML, `.env` and
web-server configuration as settings. A password policy with `minLength: 5`, an access token that lives 12 hours,
refresh tokens that never rotate or a bucket of customer documents marked public each come back as their own lead,
with the key, the value and its unit, and the baseline it was compared with. Controls that pass are recorded too.

The scanner only produces leads. The model then does the review that matters: an authorization matrix of every
route, authentication and sessions, every dangerous sink traced back to its source, business logic, data
protection, configuration, platform surfaces, and for the legal review the sign-up, consent, marketing, tracking,
checkout, deletion and permission flows.

Each finding records how it is known. Code traced from source to sink, a setting that is in force in production, a
spec without its implementation, a log or export record, or two documents that disagree are different kinds of
evidence, and the report says which one it is. A setting that is explicit in the production configuration is
reported as a configuration weakness with its value. A declaration that is not backed by code is reported under
"Needs runtime confirmation" with a potential severity and does not count toward the verdict. When one root cause
breaks several controls (a payment callback with neither a signature check nor idempotency), the finding lists each
control with its own verdict.

Every critical or high finding goes to an independent verifier. The report records who did the refutation. If no
separate agent was available and the model checked its own claim, the report is titled a draft and those results
are uploaded to SARIF as warnings. `render` refuses vulnerabilities without evidence and legal findings without a
basis or outside the published markets; when it refuses, it keeps your work in `REPORT.draft.md`.

## The legal review

Only the law of the countries where the service is published applies. A Korea-only shop is checked against Korean
law and the app stores it ships to, and nothing else.

bulwark works out the markets from what users see and pay with: the UI language and text, currency, legal wording,
store localization, payment and login SDKs, domain and phone formats, and the data collected. Hosting region counts
only as a weak signal, and comments, docs, tests and error or log strings are ignored, so a Korean team's
English-only US app is treated as a US app. Several markets can apply at once, and you can always state them with
`market=KR,EU`. If the markets can't be determined, no country's law is applied. In an interactive session bulwark
asks you; in a non-interactive run it checks only the App Store and Google Play policies, says that national law was
not checked and tells you how to rerun with `market=…`. It never assumes a market. App code alone also doesn't prove
that an app is in a store, so store rules are reported as conditional until a store listing is found.

The prepared reference, [`references/legal.md`](references/legal.md), has checked provisions for Korea (개인정보
보호법, 정보통신망법, 위치정보법, 전자상거래법 and its enforcement decree, 약관법), the EU (GDPR, ePrivacy), the United
States (California: CCPA, CalOPPA, the automatic-renewal law; federal: COPPA, CAN-SPAM), and App Store and Google Play
privacy rules. Each provision was read in the primary text, with the version that is in force and its effective
dates. A citation counts as verified only if that version is in force on the audit date; a version that takes
effect later is not accepted as verified. Other markets, Japan for example, are researched on the web during
verification, and anything that can't be checked that way is marked "not verified".

The reference comes first and the web second on purpose. The reference gives the same answer on every run, works
offline and in CI, and keeps the model from citing summaries or half-remembered article numbers. Web research is a
targeted check: whether a provision is in force, a provision the reference lacks, or a market it doesn't cover.
Queries contain statute names and article numbers only, and only official sources count.

The checks cover notice and consent at sign-up; bundled, pre-checked or forced consents; prohibited identifiers such
as Korean resident registration numbers; sensitive and children's data; trackers that load before consent;
identifiers sent to SDKs; overseas transfer; account deletion; whether a privacy policy exists and names every
category of personal data actually collected; online-store operator identity; subscriptions; marketing opt-out;
iOS purpose strings, privacy manifest and ATT; and third-party license notices. With `policy-docs`, the audit also
compares the privacy notice, terms, refund and review rules with what the code and records do, for example a
deletion promise against the deletion job, or a refund clause against the statutory deadline.

## Reports

Each audit writes `.bulwark/reports/<timestamp>/` with `REPORT.md`, `report.sarif` for GitHub code scanning and IDE
viewers, `findings.json` (the input for `/bulwark:fix`), `threat-model.md`, `inventory.json` and `candidates.json`.
Secret values are never written, only `file:line` and at most a 4-character prefix.

`REPORT.md` opens with the verdict and a severity table and a fix-first list. Then come the threat model, the
vulnerabilities (source, path, sink and guards, or the setting or record behind them, with the attack scenario,
impact, fix and a way to verify it), findings that need runtime confirmation, hardening gaps, a separate legal
section with the markets and the signals behind them, the authorization matrix, and coverage: what was examined,
whether the scanner ran, and which controls were checked and found fine. In SARIF, legal risks are a separate run
(`bulwark-legal`) without a security severity, so code scanning keeps them apart from vulnerabilities.

## Compared with other tools

Each round used the same samples and the same LLM grader for every tool, and the same request, except in the legal
round (see the note above that table). Tools are described by type only. The samples are small, deliberately
vulnerable apps written by the bulwark author, so treat the numbers as indicative; the caveats are below the tables.
These comparisons were run with bulwark 1.1.0 and 1.2.0; version 1.4.0 has not been compared with other tools.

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

**Legal** (the same apps with legal flaws added; bulwark 1.2.0 ran with no legal instruction, while the other tools
were asked to review legal and compliance risks as well)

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

What sets bulwark apart is that the legal review runs by default, limited to the published markets, with every
provision marked verified or not and legal risks kept apart from vulnerabilities in the report and in SARIF. When the
other tools were asked, they found the legal issues too; when they weren't asked, they reported about half of them or
fewer. bulwark had no false positives in either comparison round (it reported one decoy in the 1.3 rerun described
below), and every critical or high finding goes through an independent verifier, or the report says it didn't and is
marked as a draft. It also fixes what it finds, with
the root cause, the variants and regression tests, and applies hardening baselines in the same pipeline. Most of the
compared tool types only report. The official security-scan plugin and the collection that the single-topic audit
skill comes from document patching as separate steps, which were not run or measured.

bulwark is weaker in several ways. It costs about 4 to 6 times as much and takes 2.5 to 5 times as long as Claude
Code without a plugin or the general OWASP skill. In the 1.2 round its security severity accuracy (78%) was lower than
the general OWASP skill's (87%), and it tends to rate legal issues one level lower than other tools do. It reports
fewer extra findings outside the answer keys: 1 in the security round, where Claude Code without a plugin found 8, and
7 in the legal round, where the three tools asked for legal on all four samples found 22 to 24 (security and legal
counted together). And recall is not an advantage, because modern models find these obvious flaws without a plugin.

Caveats: each tool ran once per sample, there were four small samples, and the grader is an LLM. The bulwark author
wrote the samples, answer keys and severity bands, which probably favours bulwark, especially on legal severity.
The legal comparison used 1.2.0. When the samples were rerun with 1.3.0, after the market-scope rule was added,
bulwark again found every legal item within the expected severity band (19 of 19). It applied only the published
markets' law and the store policies, applied no country's law to the sample whose market couldn't be determined, and
reported one decoy on that sample. The full method, per-sample tables and evidence, including tool names, are in
[BENCHMARK.ko.md](BENCHMARK.ko.md) and [BENCHMARK-legal.ko.md](BENCHMARK-legal.ko.md) (Korean). The answer keys are
public, so rerunning those samples is a regression check, not a blind benchmark.

## Limitations

The audit is a static review. It doesn't run your code, so runtime configuration, deployed infrastructure and dynamic
behaviour still need testing. The scanner reads line by line and can't follow data across lines or files; the manual
review does that, but it can miss things. No inter-procedural analyzer such as CodeQL or Semgrep is built in,
although installed offline tools can be folded in.

The configuration checks recognise common key names and value formats. A setting with an unusual name, a value
computed at runtime or a duration without a unit is not judged, and the thresholds (an access token over 1 hour, a
password under 8 characters, and so on) are baselines, not rules for every product.

The legal review has checked provisions only for the markets listed above. Regulations below statute level (apart
from the two Korean enforcement-decree articles in the reference) and UK law were not verified. Many checks look for something present or missing in the code, so a
page hosted elsewhere can cause a false finding. Policy and terms documents are read only with `policy-docs`, and
then only to compare them with the code and records, not to review the whole document. The reference is dated: each
provision records its version, and citations after a version's end date have to be checked again.

In headless runs, commands outside the pre-approved set are refused. In the measured runs a few late edits by `fix`
were refused and the report status was not updated, so review the result. An audit with the legal pass averaged
about $2 and 6 minutes on the small samples; large repositories cost more.

### Codex differences

Codex installs the same skills, scanner and references, but some things work differently:

- Codex plugins can't include agents. Without `codex-agents --install`, nothing separate is available to refute
  critical and high findings. The model then checks its own claims, records `same_model_refutation`, and the report is
  marked as a draft.
- Codex ignores the skills' `allowed-tools`. Commands follow your Codex sandbox and approval settings instead, and
  reports need the `workspace-write` sandbox.
- There is no question tool. In an interactive session the skill asks in its reply; `codex exec` runs can't ask, so
  pass `market=…` and expect store policies only when the market is unknown.
- `${CLAUDE_PLUGIN_ROOT}` is not filled in inside Codex skills. The skills tell the model to use the folder above
  `skills/`, which Codex shows in its skill list, and that works as long as the model follows the instruction.
- Web search depends on your Codex settings. The default cached search may be stale for "is this provision in
  force?", so turn on live search for legal checks.
- What was tested: with Codex CLI 0.178.0-alpha.5 in a clean configuration, installing from the repository, the four
  skills appearing in the model's prompt, and the generated agents appearing as roles Codex can spawn. A complete
  audit driven by a Codex model has not been run as part of this release's tests.

## Privacy and trust

bulwark runs in your session with your permissions and is meant for code you own. It treats repository content as
data, not instructions, and the audit doesn't run your code. It reaches the network only to run dependency auditors,
after you agree, and to look up statute names and article numbers during legal verification; it never sends code,
file names or product details. `fix` and `harden` edit your working tree but never commit, push or deploy. Key
rotation, rule deploys and legal documents are listed as manual actions for you.

## Headless and CI

The skills pre-approve the commands they need in Claude Code: the scanner, read-only git, syntax checks, common test
runners and, for `audit`, web search. Nothing can be approved interactively in `claude -p` or CI runs, so install the
plugin normally or use an ASCII or NFC `--plugin-dir` path, give `fix` and `harden` their edits and tests up front
(for example `claude -p "/bulwark:fix severity>=high" --allowedTools Edit Write "Bash(npm test*)"`), and pass
`market=…`, because with nobody to ask an unknown market means store policies only.

In Codex, the equivalent is `codex exec --sandbox workspace-write "Use the bulwark:audit skill on this repository with
market=KR"`. `codex exec` defaults to a read-only sandbox, which can't write the report.

## Tests and benchmark

`python3 scripts/test_bulwark.py` runs the scanner and renderer regression suite. Every rule has a vulnerable case
and a safe look-alike in `scripts/rule_cases.py`, and further tests cover configuration values, notice-versus-data
comparisons, licenses, market scoping, the evidence and verification model, effective dates, drafts, older report
formats, sample detection, secret redaction, and CLI and parser edge cases.

`tests/samples/` holds four intentionally vulnerable apps with security and legal flaws (a Korean shop, an EU notes
app, a US wallet and a health app with no clear market), and `tests/answer-keys/` lists what each contains, including
decoys. Credentials in the samples are `@@BW:name@@` tokens; `python3 tests/materialize.py DEST` writes runnable
copies with fake values. `tests/bench/bench.py` is the harness behind the tables above, and `tests/bench/results/`
holds the evidence for each run.

## License

MIT, see [LICENSE](LICENSE). The plugin is provided without warranty; see the disclaimer at the top.
