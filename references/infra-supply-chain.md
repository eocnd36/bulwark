# Secrets, supply chain, CI/CD and infrastructure

## S1. Secrets (A04/A07, CWE-798)

- Sweep: the scanner covers known formats + entropy-filtered generic assignments + JWT role decoding. Also look in:
  `.env*`, `config/*.{json,yml}`, `docker-compose*.yml`, Dockerfiles (`ENV`/`ARG`), CI files, `Info.plist`,
  `GoogleService-Info.plist`, `google-services.json`, `build.gradle` (`buildConfigField`, `resValue`),
  `local.properties`, `*.xcconfig`, Terraform `*.tfvars`, Kubernetes `Secret` manifests (base64 ≠ encryption),
  notebooks, test fixtures with real-looking values, and **git history** when the repo is git
  (`git log -p -S'<prefix>'` for a found key prefix; `git log --all --diff-filter=D --name-only` for deleted `.env`).
- Classify: live server secret (critical/high) · test/sandbox key (low) · public-by-design identifier (info) ·
  placeholder (ignore). Never paste secret values into the report — use file:line and a redacted prefix.
- Remediation is **always two parts**: (1) code — load from env/secret manager, add ignore rules, provide
  `.env.example`; (2) **rotation** — the old value must be revoked at the provider, because history, forks, caches
  and built artifacts keep it. Purging history (`git filter-repo`) is optional cleanup and doesn't replace rotation.
- Client apps cannot keep secrets. A key the app needs at runtime must be either public-by-design with restrictions or
  replaced by a backend proxy.

## S2. Dependencies (A03:2025)

- Lockfiles committed for every ecosystem; CI installs with `npm ci` / `pip install --require-hashes` /
  `poetry install --sync` / `go mod verify`.
- Known vulnerabilities: run what's installed (`npm audit --omit=dev`, `pip-audit`, `osv-scanner -r .`, `govulncheck`,
  `bundle audit`, `trivy fs`). These contact public advisory databases with the dependency list — ask once before
  running. Report only advisories whose vulnerable function/version is actually used (reachability), others as
  hardening "upgrade backlog".
- Risky patterns: `latest`/`*` ranges, git/URL dependencies, typosquat-looking names, packages with `postinstall`
  scripts from unknown publishers, dependency confusion (internal package names not scoped/reserved on public
  registries), abandoned packages on security-critical paths (auth, crypto, parsers).
- Automated updates: Dependabot/Renovate config with grouping; review lockfile diffs.

## S3. CI/CD (GitHub Actions focus; same ideas for GitLab/CircleCI)

- **Pwn request**: `pull_request_target` or `workflow_run` + checkout of the PR head (`ref: ${{ github.event.pull_request.head.sha }}`)
  + running its code (install/build/test) → attacker code with secrets and write token (critical).
- **Script injection**: `${{ github.event.issue.title }}`, `...pull_request.title/body`, `...head_ref`,
  `...comment.body`, `...head_commit.message` inside `run:` → shell injection (high). Fix: pass through `env:` and quote.
- **Token permissions**: top-level `permissions: contents: read`, elevate per job; no `write-all`.
- **Third-party actions** pinned to full commit SHA; Docker actions pinned by digest.
- **Secrets**: not echoed; not passed to steps running untrusted code; environments with required reviewers for
  deploys; OIDC to cloud instead of long-lived keys.
- **Self-hosted runners** never on public repos.
- **AI agents in CI** (Claude/Codex/Copilot actions): untrusted issue/PR text reaches an agent with tools → prompt
  injection with repo write/secrets (see llm-agents.md).
- Artifact integrity: signed releases, provenance (SLSA), protected branches, required reviews, CODEOWNERS for
  workflows.

## S4. Containers

- Non-root `USER`; minimal base (distroless/alpine/slim) pinned by digest; multi-stage builds so build tools/secrets
  don't ship; no secrets in `ENV`/`ARG`/layers (use BuildKit `--mount=type=secret`); `.dockerignore` excludes `.env`,
  `.git`, keys; `HEALTHCHECK`; read-only root FS where possible; drop capabilities.
- Compose: no `privileged`, no Docker socket mounts, databases not published on `0.0.0.0`, default passwords changed.

## S5. Kubernetes

- `securityContext`: `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`,
  `capabilities.drop: [ALL]`, seccomp `RuntimeDefault`; no `hostNetwork/hostPID/hostPath`.
- RBAC least privilege; no `cluster-admin` service accounts for apps; `automountServiceAccountToken: false` when unused.
- NetworkPolicies default-deny; Secrets via external secret manager; resource limits (DoS).

## S6. Cloud / IaC (Terraform, CloudFormation, CDK)

- Storage: block public access, encryption at rest, versioning for critical buckets, no `public-read` ACLs.
- Network: no `0.0.0.0/0` on SSH/RDP/DB ports; databases not `publicly_accessible`; private subnets.
- IAM: no `*:*`; scoped roles; no long-lived access keys for workloads; MFA for humans; IMDSv2 required.
- Logging: CloudTrail/Audit Logs on, alerts for root/admin usage.
- State files (`terraform.tfstate`) contain secrets — never committed; remote state encrypted.

## S7. Edge / web server / hosting

- TLS 1.2+ only, HSTS, redirect HTTP→HTTPS, OCSP stapling; `server_tokens off`; no `autoindex`; deny dotfiles
  (`.git`, `.env`); request size limits; rate limiting at the edge for auth endpoints.
- Vercel/Netlify/Firebase Hosting: headers config (CSP etc.), preview deployments not exposing prod secrets,
  environment variables scoped per environment, `NEXT_PUBLIC_*`/`VITE_*` contain no secrets (they're bundled).
