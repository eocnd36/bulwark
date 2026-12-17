---
name: harden
description: Proactively hardens a web service or mobile app against a security baseline - detects the stack, measures the gap against concrete baselines (security headers, cookies, CORS, rate limits, error handling, secrets hygiene, CI permissions and pinning, containers, iOS ATS/Keychain/Data Protection, Android manifest/NSC/backup/R8, Firebase rules, Supabase RLS, privacy-by-default: consent records, unchecked optional consents, tracker gating, account deletion), applies the safe changes directly and proposes the risky ones with rollout steps. Use when the user asks to harden, lock down, add security headers, improve security posture, prepare for production/app-store release, or apply security best practices even without known vulnerabilities.
argument-hint: "[area: web | api | ios | android | ci | container | baas | privacy | all] [--plan-only]"
allowed-tools:
  - Read
  - Grep
  - Glob
  - Edit
  - Write
  - AskUserQuestion
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/bulwark.py" *)
  - Bash(git status*)
  - Bash(git diff*)
  - Bash(git ls-files*)
  - Bash(node --check*)
  - Bash(python3 -m py_compile*)
  - Bash(python3 -m compileall*)
  - Bash(plutil -lint*)
  - Bash(xmllint --noout*)
  - Bash(npx tsc --noEmit*)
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
---

# Bulwark harden

Close defense-in-depth gaps so that the next bug is less exploitable. This is not a vulnerability hunt (that's
`/bulwark:audit`) — but if you notice a real vulnerability while hardening, stop and report it with evidence rather
than burying it in a hardening change. Arguments: `$ARGUMENTS`.

**Host.** Runs in Claude Code and Codex. `${CLAUDE_PLUGIN_ROOT}` is the plugin root (in Codex: the folder that
contains this plugin's `skills/`, resolved to an absolute path). Tool names are Claude Code's; Codex equivalents and
fallbacks are in [hosts](${CLAUDE_PLUGIN_ROOT}/references/hosts.md).

Baselines: [hardening-baselines](${CLAUDE_PLUGIN_ROOT}/references/hardening-baselines.md) (primary) ·
[principles](${CLAUDE_PLUGIN_ROOT}/references/principles.md) · [mobile](${CLAUDE_PLUGIN_ROOT}/references/mobile.md) ·
[api-backend](${CLAUDE_PLUGIN_ROOT}/references/api-backend.md) · [infra-supply-chain](${CLAUDE_PLUGIN_ROOT}/references/infra-supply-chain.md) ·
[legal](${CLAUDE_PLUGIN_ROOT}/references/legal.md) (area `privacy`: §5 patterns as baselines)

## Step 1 — Measure

1. `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/bulwark.py" inventory .` for stack and controls; reuse the newest
   `.bulwark/reports/*/findings.json` hardening items if present.
2. For each applicable baseline section (H1-H12), check the **actual** current state in code/config — what is
   already set, where (middleware, reverse proxy config, hosting config like `vercel.json`/`firebase.json`, Info.plist,
   manifest, workflow files). Don't add a header in Express that nginx already sets; don't duplicate controls.
3. Build a gap table: control · current state (file:line or "absent") · target · risk tag (🟢/🟡/🔴 from the baseline) ·
   action. Write it into the directory printed by `bulwark.py init` as `hardening.md`. Run each command on its own
   (no `cd`, `&&`, pipes or redirections).

## Step 2 — Apply

- `--plan-only` → stop after the table.
- 🟢 items: apply directly, in the project's style.
- 🟡 items: apply, then run the build/tests; if a 🟡 change can affect real users (frame embedding, COOP with OAuth
  popups, `exported=false` on a component other apps use, minify/R8 reflection), check usages first and explain how
  to verify manually.
- 🔴 items (enforcing CSP, restricting CORS origins, tightening Firebase/Supabase rules, certificate pinning,
  HSTS preload): ship them in their safe form when one exists (CSP **Report-Only**, rules files changed but not
  deployed), otherwise propose the exact diff and rollout steps — don't silently enforce.
- Prefer configuration and existing libraries; add a dependency only if it's the standard choice for the stack
  (e.g. `helmet`) and say it must be installed.
- Area `privacy` (also in `all`): optional consent boxes default to off (🟢), consent stored as records with version
  and timestamp (🟡), trackers loaded only after consent (🔴 — changes analytics numbers; ship behind a flag or
  propose), an in-app account-deletion entry wired to a real deletion endpoint (🟡). Use the jurisdiction from
  `inventory` (legal.md §1) and apply only the baselines the published markets' law and the shipped stores require
  (pass `--market` if the user named markets); if the market is undetermined, apply only store-policy items and
  say which national items were skipped. No legal text written as final — placeholders plus a checklist for counsel.
- Never weaken an existing stricter setting to match the baseline.
- Files that make tools execute code (git hooks, `.pre-commit-config.yaml`, CI workflows) may be refused by the
  session's permission system; if so, put their exact content in the report as a proposal instead of retrying.

## Step 3 — Report

Reply with the gap table (before → after), what was applied, what needs a decision or deploy (with exact steps), and
how to verify each (e.g. `curl -sI https://host | grep -i strict-transport`, Firebase emulator test, Mozilla
Observatory, `adb shell` backup check, build + smoke test). Point to `git diff` for review. Nothing is committed.
