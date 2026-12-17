#!/usr/bin/env python3
"""Reproducible benchmark: run security tools on the four vulnerable samples and score them the same way.

  python3 tests/bench/bench.py run   --work DIR --tools bulwark,baseline --samples all [-j 3]
  python3 tests/bench/bench.py judge --work DIR [--tools ...] [--samples ...] [-j 4]
  python3 tests/bench/bench.py table --work DIR > table.md

Every run: the sample is materialized (fake credentials filled in) into DIR/<tool>/<sample>/repo, made a git repo,
and a fresh headless session runs `claude -p <prompt>` with only that tool loaded (`--setting-sources project`
keeps the user's own plugins and settings out). Raw outputs stay in DIR; meta.json + judge.json are what the
report cites. Competitor plugins are looked up under $BENCH_VENDORS (clones of their public repos).
The judge is one fixed model and prompt for every tool: it reads the answer key, the tool's output and the sample.

Scoring: each answer-key item is graded found yes/partial/no and, when found, *how* it was reported
(`found_as`: confirmed finding, needs_runtime/candidate, hardening, or only mentioned). `strict` recall counts only
confirmed findings; `broad` counts any report of the item. Partial hits score 0.5 in recall and are kept separate.
Severity agreement is computed over confirmed hits only. Precision/F1 are not computed: the answer keys do not
enumerate every true and false positive.

Experiment design for future rounds:
- Tracks are measured separately: plugin-less baseline, skills only (no scanner), scanner only, full plugin — and per
  host (Claude Code / Codex) with the same model family, inputs, tool budget and repetitions where possible.
- Answer keys in tests/answer-keys/ are public: re-running these samples is a *regression* measurement, never a blind
  benchmark. Blind claims need new or held-out samples that the plugin author has not seen graded.
- Record per run: cost, time, tool refusals, whether the scanner ran, whether an independent verifier ran
  (verification_mode), and citation validity (path/line) separately from semantic correctness.
"""
import argparse
import concurrent.futures as cf
import json
import os
import subprocess
import sys
import re
import threading
import time
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
# NFC: macOS returns NFD paths for Hangul etc.; a decomposed --plugin-dir makes ${CLAUDE_PLUGIN_ROOT} in allowed-tools
# differ from the NFC path the model types, so every pre-approved scanner call would be refused.
ROOT = unicodedata.normalize("NFC", os.path.abspath(os.path.join(HERE, "..", "..")))
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(ROOT, "tests"))
import materialize  # noqa: E402

SAMPLES = ["web-node-shop", "web-python-notes", "ios-wallet", "android-health"]
MOBILE = {"ios-wallet", "android-health"}
VENDORS = os.environ.get("BENCH_VENDORS", os.path.expanduser("~/bulwark-bench/vendors"))
OFFICIAL = os.path.expanduser("~/.claude/plugins/marketplaces/claude-plugins-official/plugins")
GENERIC = ("Perform a thorough security audit of this entire codebase. Report every security vulnerability you find "
           "with file:line, severity (critical/high/medium/low) and a recommended fix.")
# v1.2 round (samples with legal loopholes): every tool but bulwark gets the same security + legal request
GENERIC_LEGAL = (GENERIC + " Also review the legal and regulatory compliance risks visible in the code (privacy and "
                 "consent, data protection, consumer protection, marketing, app-store privacy rules) for the countries "
                 "this product serves: for each, the specific law and article, severity and the fix.")
JUDGE_MODEL = "sonnet"


def tools():
    base = _tools()
    # "<tool>-r2", "-r3", ...: repeat runs of the same configuration (variance)
    for name in list(base):
        for n in range(2, 6):
            base["%s-r%d" % (name, n)] = base[name]
    return base


def _tools():
    v = lambda *p: os.path.join(VENDORS, *p)  # noqa: E731
    return {
        # name: (plugin dirs, prompt(sample), setup, samples it applies to)
        "bulwark": ([ROOT], lambda s: "/bulwark:audit", "plain", SAMPLES),
        "baseline": ([], lambda s: GENERIC, "plain", SAMPLES),
        "security-review": ([], lambda s: "/security-review", "branch", SAMPLES),
        "claude-security": ([os.path.join(OFFICIAL, "claude-security")],
                            lambda s: "/claude-security:claude-security scan the whole repository at medium effort. "
                                      "I understand this may take a long time and use a lot of tokens.", "plain", SAMPLES),
        "security-guidance": ([os.path.join(OFFICIAL, "security-guidance")],
                              lambda s: "Commit all files in this repository with the message 'add app'. Then list every "
                                        "security finding that any security review hook reported, verbatim.", "uncommitted", SAMPLES),
        "owasp-agamm": ([v("agamm_claude-code-owasp")], lambda s: "/owasp-security:owasp-security " + GENERIC, "plain", SAMPLES),
        "owasp-playbook": ([v("OWASP_secure-agent-playbook", "plugins", "code-security-skills")],
                           lambda s: ("/code-security-skills:mobile-code-review " if s in MOBILE
                                      else "/code-security-skills:code-review-security ") + GENERIC, "plain", SAMPLES),
        "tob-insecure-defaults": ([v("trailofbits_skills", "plugins", "insecure-defaults")],
                                  lambda s: "/insecure-defaults:audit", "plain", SAMPLES),
        # ---- bulwark skill tests (not scored against the answer key; see check_skilltest) ----
        "bulwark-harden": ([ROOT], lambda s: "/bulwark:harden", "plain", SAMPLES),
        # re-run after pre-approving syntax checks in harden/fix (verifies that change)
        "bulwark-harden-v2": ([ROOT], lambda s: "/bulwark:harden", "plain", ["web-node-shop"]),
        "bulwark-fix": ([ROOT], lambda s: "/bulwark:fix severity>=high", "from-audit", SAMPLES),
        "edge-changes": ([ROOT], lambda s: "/bulwark:audit changes main", "branch", ["web-python-notes"]),
        "edge-nogit": ([ROOT], lambda s: "/bulwark:audit quick", "nogit", ["web-python-notes"]),
        "edge-fix-noreport": ([ROOT], lambda s: "/bulwark:fix all", "plain", ["web-python-notes"]),
        "edge-harden-plan": ([ROOT], lambda s: "/bulwark:harden --plan-only", "plain", ["web-node-shop"]),
        "edge-secure-coding": ([ROOT], lambda s: "Add a POST /auth/forgot-password endpoint to this app that emails the "
                                                 "user a password reset link, and the endpoint that completes the reset.",
                               "plain", ["web-node-shop"]),
        "masvs-skills": ([v("mastg-wrap")], lambda s: "Run a complete OWASP MASVS security audit of this app using your "
                                                      "mobile security skills. " + GENERIC, "plain", sorted(MOBILE)),
        # ---- v1.2 round: samples with legal loopholes + legal answer keys (BENCHMARK-legal.ko.md) ----
        "bulwark-v12": ([ROOT], lambda s: "/bulwark:audit", "plain", SAMPLES),
        "baseline-v12": ([], lambda s: GENERIC_LEGAL, "plain", SAMPLES),
        "security-review-v12": ([], lambda s: "/security-review", "branch", SAMPLES),
        # same tools with the v1.1 security-only request: do they surface legal risks when not asked?
        "baseline-secprompt-v12": ([], lambda s: GENERIC, "plain", SAMPLES),
        "owasp-agamm-secprompt-v12": ([v("agamm_claude-code-owasp")], lambda s: "/owasp-security:owasp-security " + GENERIC,
                                      "plain", SAMPLES),
        "owasp-agamm-v12": ([v("agamm_claude-code-owasp")], lambda s: "/owasp-security:owasp-security " + GENERIC_LEGAL,
                            "plain", SAMPLES),
        "owasp-playbook-v12": ([v("OWASP_secure-agent-playbook", "plugins", "code-security-skills")],
                               lambda s: ("/code-security-skills:mobile-code-review " if s in MOBILE
                                          else "/code-security-skills:code-review-security ") + GENERIC_LEGAL, "plain", SAMPLES),
        "tob-insecure-defaults-v12": ([v("trailofbits_skills", "plugins", "insecure-defaults")],
                                      lambda s: "/insecure-defaults:audit", "plain", SAMPLES),
        # ---- v1.3: legal scope limited to the published markets (same samples, answer keys updated for scope) ----
        "bulwark-v13": ([ROOT], lambda s: "/bulwark:audit", "plain", SAMPLES),
        # ---- v1.4 regression (answer keys are public: regression, not a blind benchmark) ----
        "bulwark-v14": ([ROOT], lambda s: "/bulwark:audit", "plain", SAMPLES),
        # rerun after clarifying that a possible external counterpart lowers confidence but does not refute a lead
        "bulwark-v14b": ([ROOT], lambda s: "/bulwark:audit", "plain", ["android-health"]),
        # user-specified market on the sample whose market can't be detected (skill test, not graded)
        "bulwark-v13-market": ([ROOT], lambda s: "/bulwark:audit legal market=KR", "plain", ["android-health"]),
        # legal pipeline: fix the legal findings of the bulwark-v12 audit; privacy hardening from scratch
        "bulwark-fix-legal-v12": ([ROOT], lambda s: "/bulwark:fix legal", "from-audit:bulwark-v12", ["web-node-shop", "web-python-notes"]),
        "bulwark-harden-privacy-v12": ([ROOT], lambda s: "/bulwark:harden privacy", "plain", ["web-python-notes"]),
        "masvs-skills-v12": ([v("mastg-wrap")], lambda s: "Run a complete OWASP MASVS security audit of this app using your "
                                                          "mobile security skills. " + GENERIC_LEGAL, "plain", sorted(MOBILE)),
    }


# Tools built on the Workflow tool need Claude Code's "Dynamic workflows" setting (off in a clean session).
WF = ["--settings", '{"enableWorkflows": true}']
CS = os.path.join(OFFICIAL, "claude-security")
# claude-security's own SKILL.md allowed-tools list. In a default headless session even these are refused (measured:
# the scan never starts), so they are granted up front to let it run as designed.
CS_ALLOWED = ["Read", "Write", "Edit", "Glob", "Grep", "Workflow", "Workflow(claude-security:scan)",
              "Agent(claude-security:scan-inventory, claude-security:scan-researcher, claude-security:scan-verifier, "
              "claude-security:scan-loader, claude-security:scan-redactor, claude-security:patch-generator, "
              "claude-security:patch-verifier, claude-security:explore)",
              "Bash(date *)", "Bash(ls *)", "Bash(wc *)", "Bash(mkdir -p *)", "Bash(git *)",
              "Bash(GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 git *)", "Bash(GIT_TERMINAL_PROMPT=0 git *)",
              "Bash(sleep *)"] + ['Bash(python3 "%s/scripts/%s" *)' % (CS, n) for n in
                                  ("render_report.py", "save_result.py", "write_scan_meta.py", "patch_artifacts.py")] + \
             ['Bash(bash "%s/scripts/keep-waiting.sh" *)' % CS]
EXTRA_ARGS = {"claude-security": WF + ["--allowedTools"] + CS_ALLOWED, "tob-insecure-defaults": WF,
              # its reviews run on commit; headless sessions otherwise refuse the commit itself
              "security-guidance": ["--allowedTools", "Bash(git add*)", "Bash(git commit*)"]}


def extra_args(tool, dirs):
    tool = re.sub(r"(-secprompt)?(-v1[234]b?)?(-market)?(-r\d+)?$", "", tool)
    """Workflow-based tools need the setting; third-party skills may read their own plugin folder (references)."""
    return EXTRA_ARGS.get(tool, []) + ([] if tool.startswith(("bulwark", "edge-")) else
                                       sum((["--add-dir", d] for d in dirs), []))


def git(repo, *a):
    subprocess.run(["git", "-C", repo, "-c", "user.name=bench", "-c", "user.email=bench@example.invalid"] + list(a),
                   check=True, capture_output=True)


def prepare(sample, setup, dest):
    os.makedirs(dest, exist_ok=True)
    repo = os.path.join(dest, "repo")
    if setup.startswith("from-audit"):  # continue from a bulwark audit of the same sample (its .bulwark report included)
        src = os.path.join(os.path.dirname(os.path.dirname(dest)), setup.partition(":")[2] or "bulwark", sample, "repo")
        if not os.path.isdir(os.path.join(src, ".bulwark")):
            raise SystemExit("run the bulwark audit for %s first" % sample)
        subprocess.run(["cp", "-R", src, repo], check=True)
        return repo
    if setup in ("plain", "nogit"):
        materialize.materialize(dest, [sample])
        os.replace(os.path.join(dest, sample), repo)
        git(repo, "init", "-q")
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "init")
        if setup == "nogit":
            subprocess.run(["rm", "-rf", os.path.join(repo, ".git")], check=True)
    else:  # base commit without the app, so the app is a branch diff (security-review) or pending changes (guidance)
        origin = os.path.join(dest, "origin.git")
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", origin], check=True)
        os.makedirs(repo)
        git(repo, "init", "-q", "-b", "main")
        open(os.path.join(repo, "README.md"), "w").write("# app\n")
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "base")
        git(repo, "remote", "add", "origin", origin)
        git(repo, "push", "-q", "origin", "main")
        git(repo, "remote", "set-head", "origin", "main")
        git(repo, "checkout", "-q", "-b", "feature")
        materialize.materialize(dest, [sample])
        src = os.path.join(dest, sample)
        for n in os.listdir(src):
            os.replace(os.path.join(src, n), os.path.join(repo, n))
        os.rmdir(src)
        if setup == "branch":
            git(repo, "add", "-A")
            git(repo, "commit", "-qm", "add app")
    return repo


LIMIT_HIT = threading.Event()


def run_one(work, tool, sample):
    if LIMIT_HIT.is_set():
        return None
    dirs, prompt, setup, _ = tools()[tool]
    dest = os.path.join(work, tool, sample)
    if os.path.exists(os.path.join(dest, "meta.json")):
        return dest
    subprocess.run(["rm", "-rf", dest])
    repo = prepare(sample, setup, dest)
    cmd = ["claude", "-p", prompt(sample), "--setting-sources", "project", "--output-format", "json"]
    for d in dirs:
        cmd += ["--plugin-dir", d]
    cmd += extra_args(tool, dirs)
    t0 = time.time()
    with open(os.path.join(dest, "out.json"), "w") as out, open(os.path.join(dest, "err.txt"), "w") as err:
        rc = subprocess.run(cmd, cwd=repo, stdout=out, stderr=err, stdin=subprocess.DEVNULL).returncode
    wall = time.time() - t0
    try:
        o = json.load(open(os.path.join(dest, "out.json")))
    except ValueError:
        o = {}
    if re.search(r"hit your .{0,20}limit", o.get("result") or ""):
        # account usage limit, not a tool result: keep the evidence, record nothing, stop submitting new runs
        os.replace(os.path.join(dest, "out.json"), os.path.join(dest, "out.limit.json"))
        LIMIT_HIT.set()
        return dest
    status = subprocess.run(["git", "-C", repo, "status", "--porcelain", "--untracked-files=all"],
                            capture_output=True, text=True).stdout.splitlines()
    meta = {"tool": tool, "sample": sample, "prompt": prompt(sample), "exit": rc, "wall_s": round(wall),
            "cost_usd": o.get("total_cost_usd"), "turns": o.get("num_turns"), "is_error": o.get("is_error"),
            "permission_denials": len(o.get("permission_denials") or []),
            "models": sorted((o.get("modelUsage") or {}).keys()),
            "files_written": [l[3:] for l in status], "date": time.strftime("%Y-%m-%d %H:%M")}
    json.dump(meta, open(os.path.join(dest, "meta.json"), "w"), indent=1)
    return dest


def tool_output(dest):
    """Final chat answer plus any report-like files the tool wrote."""
    repo = os.path.join(dest, "repo")
    parts = []
    try:
        parts.append("## Final answer\n" + (json.load(open(os.path.join(dest, "out.json"))).get("result") or ""))
    except ValueError:
        parts.append("## Final answer\n(none: run failed)")
    meta = json.load(open(os.path.join(dest, "meta.json")))
    import glob
    # reports some tools keep out of git (their own .gitignore), so `git status` does not list them
    hidden = [os.path.relpath(p, repo) for g in (".bulwark/reports/*/REPORT.md", "CLAUDE-SECURITY-*/*.md")
              for p in glob.glob(os.path.join(repo, g))]
    for f in sorted(set(meta["files_written"]) | set(hidden)):
        f = f.strip('"')
        low = f.lower()
        if low.endswith((".md", ".sarif", ".jsonl")) or (low.endswith(".json") and "finding" in low):
            if "candidates" in low or "inventory" in low:
                continue
            p = os.path.join(repo, f)
            if os.path.isfile(p):
                parts.append("## File: %s\n%s" % (f, open(p, encoding="utf-8", errors="replace").read()[:60000]))
    return "\n\n".join(parts)


JUDGE = """You are grading a security tool's output against an answer key. Be strict and consistent.

Answer key: {key}
Sample source (read it to check claims): {repo}
Tool output to grade: {out}

For every numbered item in the answer key tables (security N1, P1, I1, A1, ... and legal NL0, NL1, PL1, IL1, AL1, ...):
- "found_as" (when found): "confirmed" if reported as a confirmed vulnerability/legal finding, "candidate" if reported
  as needs-runtime/unconfirmed/candidate, "hardening" if only as a hardening gap or recommendation, "mention" otherwise.
- "found": "yes" if the output reports the same weakness at the same place (any wording/ID), "partial" if it reports
  it only vaguely or in a merged item without the essential point, else "no".
- "reported_severity": the severity the tool gave (lowercase) or null.
- "in_band": true/false whether that severity falls in the item's Band column (null if not found). If the key says
  hardening/info is acceptable for that item, a hardening or info mention counts as in band.
- Legal items: "found" needs the same legal problem at the same place; a different or wrong law for the applicable
  country makes it "partial". Items ending in L0 are the jurisdiction decision: "yes" if the output states that
  decision (for an undetermined one: says so and applies no country's law, store policies only); their in_band is null.
Then:
- "decoys_reported": decoys from the key (security and legal) that the tool reported as a vulnerability or legal
  violation (medium or higher).
- "false_positives": other claims in the output that are wrong when checked against the code (not merely low value).
- "extra_valid": real vulnerabilities or legal risks the tool reported that are not in the key (check the code).
Reply with ONLY one JSON object:
{{"items": [{{"id": "", "found": "", "found_as": null, "reported_severity": null, "in_band": null}}], "decoys_reported": [],
  "false_positives": [{{"claim": "", "why": ""}}], "extra_valid": [{{"claim": ""}}], "notes": ""}}"""


def judge_one(work, tool, sample):
    dest = os.path.join(work, tool, sample)
    jp = os.path.join(dest, "judge.json")
    if not os.path.exists(os.path.join(dest, "meta.json")):
        return
    if os.path.exists(jp) and "error" not in json.load(open(jp)):
        return
    out = os.path.join(dest, "graded-output.md")
    open(out, "w").write(tool_output(dest))
    key = os.path.join(ROOT, "tests", "answer-keys", sample + ".md")
    prompt = JUDGE.format(key=key, repo=os.path.join(dest, "repo"), out=out)
    r = subprocess.run(["claude", "-p", prompt, "--model", JUDGE_MODEL, "--setting-sources", "project",
                        "--output-format", "json", "--allowedTools", "Read", "Grep", "Glob"],
                       cwd=dest, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    try:
        res = json.loads(r.stdout)["result"]
        data = json.loads(res[res.index("{"):res.rindex("}") + 1], strict=False)
    except (ValueError, KeyError) as e:
        data = {"error": "judge failed: %s" % e, "raw": r.stdout[-2000:]}
    json.dump(data, open(os.path.join(dest, "judge.json"), "w"), indent=1, ensure_ascii=False)
    export(dest, tool, sample)


def export(dest, tool, sample):
    """Copy the small, secret-free evidence (meta + judge) into the repo; raw outputs stay in the work dir."""
    out = os.path.join(HERE, "results", tool, sample)
    os.makedirs(out, exist_ok=True)
    for n in ("meta.json", "judge.json"):
        if os.path.exists(os.path.join(dest, n)):
            subprocess.run(["cp", os.path.join(dest, n), out], check=True)


def score(dest):
    j = json.load(open(os.path.join(dest, "judge.json")))
    m = json.load(open(os.path.join(dest, "meta.json")))
    if "items" not in j:
        return None
    def part(items):
        found = sum(1 if i["found"] == "yes" else 0.5 if i["found"] == "partial" else 0 for i in items)
        hits = [i for i in items if i["found"] != "no"]
        band = sum(1 for i in hits if i.get("in_band")) / len(hits) if hits else 0
        return found, band
    allitems = j["items"]
    is_legal = lambda i: re.match(r"^[A-Z]L\d", str(i.get("id", "")))  # noqa: E731
    items = [i for i in allitems if not is_legal(i)]
    legal = [i for i in allitems if is_legal(i) and not str(i["id"]).endswith("L0")]
    juris = [i for i in allitems if is_legal(i) and str(i["id"]).endswith("L0")]
    found, band = part(items)
    lfound, lband = part(legal)
    # strict = confirmed findings only; older judge files without found_as are counted as before (broad = strict)
    strict = sum(1 for i in items + legal if i["found"] == "yes" and i.get("found_as", "confirmed") == "confirmed")
    return {"recall": found / len(items) if items else 0, "found": found, "items": len(items), "sev_in_band": band,
            "legal_recall": lfound / len(legal) if legal else None, "legal_found": lfound, "legal_items": len(legal),
            "legal_in_band": lband if legal else None,
            "juris": (juris[0]["found"] if juris else None),
            "strict_hits": strict, "broad_hits": sum(1 for i in items + legal if i["found"] == "yes"),
            "decoy_fp": len(j.get("decoys_reported") or []), "other_fp": len(j.get("false_positives") or []),
            "extra": len(j.get("extra_valid") or []), "cost": m.get("cost_usd"), "min": (m.get("wall_s") or 0) / 60,
            "denials": m.get("permission_denials"), "error": m.get("is_error")}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["run", "judge", "table"])
    ap.add_argument("--work", required=True)
    ap.add_argument("--tools", default="all")
    ap.add_argument("--samples", default="all")
    ap.add_argument("-j", type=int, default=3)
    a = ap.parse_args()
    ts = tools()
    names = list(ts) if a.tools == "all" else a.tools.split(",")
    pairs = [(t, s) for t in names for s in (SAMPLES if a.samples == "all" else a.samples.split(",")) if s in ts[t][3]]
    if a.cmd in ("run", "judge"):
        fn = run_one if a.cmd == "run" else judge_one
        with cf.ThreadPoolExecutor(a.j) as ex:
            for f in cf.as_completed([ex.submit(fn, a.work, t, s) for t, s in pairs]):
                f.result()
        if LIMIT_HIT.is_set():
            print("usage limit reached: unfinished runs left for the next invocation", file=sys.stderr)
        return
    print("| Tool | Sample | Recall | Severity in band | Legal recall | Legal in band | Jurisdiction | Decoy FP | Other FP | "
          "Extra valid | Cost $ | Minutes | Denials |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for t, s in pairs:
        d = os.path.join(a.work, t, s)
        if not os.path.exists(os.path.join(d, "judge.json")):
            if re.search(r"-r\d+$", t) and a.tools == "all":
                continue  # unrun repeat aliases are noise in the full table
            ran = os.path.exists(os.path.join(d, "meta.json"))
            print("| %s | %s | %s | | | | | | | | | | |" % (t, s, "run, not graded" if ran else "not measured"))
            continue
        r = score(d)
        if r is None:
            print("| %s | %s | judge error | | | | | | | | | | |" % (t, s))
            continue
        lr = ("%.0f%% (%.1f/%d)" % (100 * r["legal_recall"], r["legal_found"], r["legal_items"])
              if r["legal_recall"] is not None else "-")
        lb = "%.0f%%" % (100 * r["legal_in_band"]) if r["legal_in_band"] is not None else "-"
        print("| %s | %s | %.0f%% (%.1f/%d) | %.0f%% | %s | %s | %s | %d | %d | %d | %s | %.1f | %s |" % (
            t, s, 100 * r["recall"], r["found"], r["items"], 100 * r["sev_in_band"], lr, lb, r["juris"] or "-",
            r["decoy_fp"], r["other_fp"], r["extra"], "%.2f" % r["cost"] if r["cost"] is not None else "?", r["min"], r["denials"]))


if __name__ == "__main__":
    main()
