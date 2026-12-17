---
name: fix
description: Remediates security findings from a bulwark audit report - fixes each vulnerability at its root cause in the project's own style, fixes every variant of the same pattern, adds an exploit-style regression test, re-scans, has critical/high patches independently verified, and updates the report. Also remediates legal/compliance findings (consent UI and records, prohibited data, account deletion, tracker gating, required disclosures) without writing legal text as authoritative. Use when the user asks to fix, patch, remediate or resolve security findings or vulnerabilities, or legal/privacy compliance findings (e.g. "/bulwark:fix BW-003", "fix all high and critical", "fix the consent issues").
argument-hint: "[BW-ID ... | severity>=high | all | legal] [--with-hardening] [--with-legal] [report path]"
allowed-tools:
  - Read
  - Grep
  - Glob
  - Edit
  - Write
  - AskUserQuestion
  - Agent(bulwark:finding-verifier)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/bulwark.py" *)
  - Bash(git status*)
  - Bash(git diff*)
  - Bash(git log*)
  - Bash(git ls-files*)
  - Bash(git rev-parse*)
  - Bash(npm test*)
  - Bash(npm run test*)
  - Bash(npx jest*)
  - Bash(npx vitest*)
  - Bash(node --test*)
  - Bash(pytest*)
  - Bash(python3 -m pytest*)
  - Bash(python3 -m unittest*)
  - Bash(go test*)
  - Bash(cargo test*)
  - Bash(./gradlew test*)
  - Bash(./gradlew lint*)
  - Bash(swift test*)
  - Bash(xcodebuild test*)
  - Bash(bundle exec rspec*)
  - Bash(php artisan test*)
  - Bash(node --check*)
  - Bash(python3 -m py_compile*)
  - Bash(python3 -m compileall*)
  - Bash(plutil -lint*)
  - Bash(xmllint --noout*)
  - Bash(npx tsc --noEmit*)
---

# Bulwark fix

Turn verified findings into correct, minimal, tested code changes — without breaking the app and without hiding
problems. Arguments: `$ARGUMENTS`.

**Host.** Runs in Claude Code and Codex. `${CLAUDE_PLUGIN_ROOT}` is the plugin root (in Codex: the folder that
contains this plugin's `skills/`, resolved to an absolute path). Tool names are Claude Code's; Codex equivalents and
fallbacks are in [hosts](${CLAUDE_PLUGIN_ROOT}/references/hosts.md).

References: [severity-and-verification](${CLAUDE_PLUGIN_ROOT}/references/severity-and-verification.md) ·
[web](${CLAUDE_PLUGIN_ROOT}/references/web.md) · [api-backend](${CLAUDE_PLUGIN_ROOT}/references/api-backend.md) ·
[mobile](${CLAUDE_PLUGIN_ROOT}/references/mobile.md) · [infra-supply-chain](${CLAUDE_PLUGIN_ROOT}/references/infra-supply-chain.md) ·
[hardening-baselines](${CLAUDE_PLUGIN_ROOT}/references/hardening-baselines.md) · [report-schema](${CLAUDE_PLUGIN_ROOT}/references/report-schema.md) ·
[legal](${CLAUDE_PLUGIN_ROOT}/references/legal.md) (§5 fix patterns)

## Step 0 — Load findings and select targets

1. Report: the path given, else the one printed by `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/bulwark.py" latest`. If none exists, tell the user and run
   the audit workflow first: read `${CLAUDE_PLUGIN_ROOT}/skills/audit/SKILL.md` and follow it in `quick` mode (or
   `full` if they asked for a thorough job), then continue here. This skill has no web tools, so the audit's web
   checks of legal provisions are skipped there (bases stay `verified: false`); a separate `/bulwark:audit` does them.
2. Targets: listed IDs; or `severity>=X`; or `all`. Default (no argument): every `open` **vulnerability**, critical
   first. Hardening items only with `--with-hardening` or when listed by ID (otherwise point to `/bulwark:harden`).
   Legal items with `legal` (legal only), `--with-legal`, `all`, or when listed by ID.
3. Staleness: for each target, re-read the code at `location`. If the code changed and the issue is gone, mark it
   `fixed` with `fix_note: "already resolved in current code"`; if it moved, follow it.

Execution rules: one command per Bash call (no `cd`, `&&`, pipes, redirections or `$(…)`), file tools for reading
and editing, and subagents dispatched in the foreground — all Agent calls of a step in one message with
`run_in_background: false` (a background completion starts a new turn without this skill's pre-approved tools).

## Step 1 — Preflight

- `git status`: note unrelated uncommitted changes; touch only files your fixes need. Never commit, push, stash,
  reset or create branches — the user reviews the diff.
- Find the project's test/build commands (package.json scripts, pytest/tox, Gradle, xcodebuild, Makefile). Run the
  existing tests once to learn the baseline (pre-existing failures are not yours). If dependencies aren't installed
  and installing needs the network, ask once; if declined or non-interactive, proceed without running tests and say
  so for every fix (`fix_note: "tests not run: <reason>"`).

## Step 2 — Fix loop (one finding at a time, highest severity first)

For each target:

1. **Root cause.** Fix where the weakness originates — the shared query helper, auth middleware, serializer,
   storage wrapper, rules file — not just the reported line. Use the framework's own mechanism (parameter binding,
   ORM scoping, `jwt.verify` with `algorithms`, output encoding, `execFile` with args, Keychain/Keystore, NSC,
   RLS). Match the surrounding code style. No new dependency when the stdlib/framework/installed libs suffice; if one
   is genuinely needed (e.g. argon2/bcrypt for passwords, helmet), add it to the manifest and say it must be installed.
2. **Variants.** Grep for the same pattern across the repo (same sink API, same unsafe helper, same missing check on
   sibling routes) and fix every instance in scope. List them in `fix_note`.
3. **Preserve behaviour** for legitimate users. Specifically:
   - Password hash migration (MD5/SHA → argon2id/bcrypt): verify the legacy hash on login, then rehash and store
     the new hash; don't invalidate everyone's password.
   - Secrets: replace with env/secret-manager lookups that **fail closed** at startup if missing; add the name to
     `.env.example`; add ignore rules; set `status: needs-manual` with exact rotation steps (provider, key name). Code
     changes do not revoke a leaked key.
   - JWT secret change / session-cookie changes invalidate sessions — note it.
   - Access-control fixes return 404 for objects the caller doesn't own (no existence oracle).
   - Mobile storage migrations: read the old location once, write to Keychain/Keystore, delete the old copy.
   - Rules/RLS changes (Firebase, Supabase) and CORS/CSP tightening can lock out legitimate clients: write the change,
     mark `needs-manual` for deploy + test with two users, and describe the test.
   - Client-side entitlement or price logic: the real fix is server-side. Implement it if the server is in the repo;
     otherwise change the client to rely on the server answer and mark `needs-manual` for the server work.
   - Legal findings (legal.md §5): change the mechanism, not the law's wording — unchecked optional boxes, consents
     split and stored as records, sign-up that works without optional consents, the prohibited field and column
     removed, trackers behind consent, an account-deletion path that really deletes. Business facts (사업자등록번호,
     policy text, registrations) get placeholders and `needs-manual`; never present drafted policy/terms text as
     final. Removing collected data (e.g. stored RRNs) is `needs-manual`: data deletion is the user's call.
     Fix for the finding's own jurisdictions only (the report's published markets); don't add other countries'
     mechanisms (e.g. a "Do Not Sell" link for a Korea-only shop) unless the user asks.
4. **Regression test.** Add a test in the project's existing framework that performs the attack and asserts it fails
   (e.g. `q="' OR 1=1--"` returns no extra rows; another user's order → 404; `../../etc/passwd` → 400; forged token →
   401; deep link transfer requires confirmation). No test framework? Add the smallest runnable check that fits the
   stack, or document a manual reproduction in `fix_note` — don't build test infrastructure from scratch.
5. **Run** the relevant tests/build/linter. A fix that breaks the build or unrelated tests is not done — revise it.
6. **Rescan** the touched files: `bulwark.py scan . --paths <files...>` (legal findings: add `--market` with the
   report's `meta.jurisdiction.markets`, or a lead can vanish only because it fell out of scope); the original rule must no longer fire for
   that line (if it still matches a now-safe line, explain why in `fix_note`; never add suppression comments).
   Project-level legal checks (missing deletion path, privacy policy, operator identity…) don't run on scoped scans
   (`legal_project_checks: skipped`): confirm those with the full rescan in step 4.
7. Update the finding: `status: fixed` (or `needs-manual`), `fix_note`: what changed (files), variants fixed, test
   added + result, side effects.

Never: delete or weaken tests, silence the scanner, add `# nosec`/`eslint-disable` to hide a finding, broaden
permissions to make something pass, or "fix" by removing a feature unless the user agrees.

## Step 3 — Independent patch verification (critical and high, including legal)

Dispatch `bulwark:finding-verifier` agents in parallel (foreground, one message; Codex: hosts.md) in **patch-review** mode: give each the absolute repo path,
the original finding(s) with evidence, the list of changed files, and the output of `git diff -- <those files>`
pasted into the prompt (verifiers have no shell; untracked new files: give their paths so they Read them). Ask: does the
original exploit still work by any route (other callers, other HTTP methods, encodings)? Did the change introduce a
new weakness or break legitimate behaviour? Apply their feedback; repeat until they confirm or you can cite why
their concern doesn't hold. Without a subagent, review the patch yourself and say in `fix_note` that the patch
review was not independent.

## Step 4 — Close out

1. Full rescan: `bulwark.py scan . --out <run>/candidates-after.json` (plus `--market <the report's markets>` when the
   report has legal findings); compare with the earlier candidates to make
   sure nothing new appeared in touched files.
2. Write the updated `findings.json` (same IDs, updated `status`/`fix_note`) and re-render it
   (`bulwark.py render <run>/findings.json`).
3. Reply with a table: ID · severity · status · what changed · test result. Then the **manual actions** list
   (key rotation, rules deploys, server-side work, app-store resubmission, policy/terms updates and counsel review for
   legal items) and remaining open findings.
   Point the user to `git diff` for review.
