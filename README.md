# Diff Guard for Orca

**Local Git worktree diff risk radar for multi-agent development in [Stably AI Orca](https://github.com/stablyai/orca).**

When multiple coding agents work in parallel across separate Git worktrees, it is easy to miss leaked credentials, risky dependency scripts, silent TLS bypasses, Trojan Source characters, or out-of-scope edits. **Diff Guard** scans your local Orca Git worktrees automatically—making no network or telemetry requests of its own, with zero runtime dependencies—so you can review high-risk diffs in one sidebar panel before committing or opening a PR.

> **Scope note (v0.1.x):** Diff Guard is an **advisory local scanner**, not a pre-commit blocker or a full SAST/secret-scanning replacement. It surfaces high-signal diff risks quickly and transparently reports whenever scan coverage is partial.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/diff-guard-critical-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="images/diff-guard-critical-light.png" />
    <img alt="Diff Guard sidebar panel highlighting critical secret, supply-chain, and Trojan Source findings" src="images/diff-guard-critical-dark.png" width="100%" />
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/diff-guard-coverage-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="images/diff-guard-coverage-light.png" />
    <img alt="Diff Guard blast radius, auth-path alerts, and partial scan coverage details" src="images/diff-guard-coverage-dark.png" width="100%" />
  </picture>
</p>

---

## Features

- **Fleet-wide & Scoped Worktree Scanning**: Inspects staged changes, unstaged changes, and small untracked text files across all active local Git worktrees (excluding hidden Orca projects by default).
- **4 Built-in Risk Rule Families (15 Rules)**:
  - **Secrets (`SEC-001`–`SEC-004`)**: Cloud/AI/npm/GitHub/Stripe/Slack tokens, AWS secret keys (including JSON/Unicode-escaped strings), private key blocks (PEM/OpenSSH/PGP), remote DB connection strings, and sensitive `.env`/key files.
  - **Supply Chain (`SUP-001`–`SUP-004`)**: Structured `package.json` lifecycle script diffs (`preinstall`/`install`/`postinstall`/`prepare`), CI/CD & infrastructure files, auth/security-sensitive paths, and lockfile deletion/churn.
  - **Injection & Dangerous Execution (`INJ-001`–`INJ-004`)**: Trojan Source hidden Bidi/zero-width Unicode characters (rendered explicitly as `[U+XXXX]`), remote pipe-to-shell/destructive commands, disabled TLS verification, and prompt-injection heuristics.
  - **Blast Radius (`BLR-001`–`BLR-003`)**: Excessive changed file count, excessive net changed lines, and bulk deletion of test files.
- **Honest Coverage Reporting**: Distinguishes `complete`, `partial`, `failed`, and `no-worktrees` outcomes. Never reports a clean verdict when Git discovery fails, a linked worktree is broken, or files exceed scan limits—and expands per-worktree skip details directly in the panel and exported reports.
- **Fast Triage in Orca's Sidebar**: Filter by worktree scope, severity tab (`All` / `Crit` / `Warn` / `Ack`), category, or keyword search; jump straight to any file via **Open File**; persist evidence-bound **Acknowledgements** (with automatic invalidation when underlying risk evidence changes and a two-step **Reset acknowledgements** control).
- **Agent-aware Auto-Rescan & Status Bar**: Automatically debounces and rescans the affected worktree when an agent transitions to `done` or `waiting`, updates Orca's status bar indicator (`Guard: Clean` / `N warn` / `N crit` / `Partial` / `Error`), and optionally shows a desktop notification for newly introduced critical risks.
- **Redacted Markdown Audit Reports**: Export scope-accurate Markdown summaries with recognized credentials masked automatically.

---

## Detection Rules

| Rule | Severity | Category | What It Checks |
| :--- | :--- | :--- | :--- |
| `SEC-001` | Critical | Secret | AWS Access Keys & Secret Access Keys (incl. JSON/Unicode escapes), OpenAI, Anthropic, GitHub, npm (`npm_` / `_authToken`), Stripe live keys, Slack, and Google API keys. Filters obvious placeholders and synthetic `-test`/`mock` tokens. |
| `SEC-002` | Critical | Secret | Private key block headers (`RSA`, `EC`, `OPENSSH`, `DSA`, `PGP`, `ENCRYPTED`, `PGP PRIVATE KEY BLOCK`). |
| `SEC-003` | Critical | Secret | Hardcoded database URIs with credentials for non-local hosts (`postgres`, `mysql`, `mariadb`, `mongodb`, `redis`, `amqp`, incl. IPv6). Ignores `localhost`, template variables (`${...}`), and `.env.example`. |
| `SEC-004` | Critical | Secret | Modified/untracked sensitive files (`.env`, `.env.local`, `.env.production`, `id_rsa`, `*.key`, `*.p12`, private `.pem`). Allows `.env.example`/`.template`/`.sample`, deletions, and public-certificate-only `.pem` bundles. |
| `SUP-001` | Critical | Supply Chain | Added or modified `scripts.{preinstall,install,postinstall,prepare}` in `package.json` via structured JSON comparison (ignores dependencies with matching names; supports compact JSON and renames). |
| `SUP-002` | Warning | Supply Chain | Changes or renames touching `.github/workflows/**`, `.github/actions/**/action.yml`, `.gitlab-ci.yml`, `Dockerfile*`, `docker-compose*.yml`, `Makefile`, `.husky/**`, `Jenkinsfile`, `.npmrc`. |
| `SUP-003` | Warning | Supply Chain | Changes or renames touching auth/security-sensitive paths (`auth`, `authentication`, `authorization`, `security`, `permission`, `rbac`, `oauth`, `oauth2`, `jwt`, `middleware`, `acl`, incl. CamelCase class names). Skips docs and test files. |
| `SUP-004` | Info / Warning | Supply Chain | Deleted or renamed-away dependency lockfiles (`Warning`), or large lockfile churn (`>= 300` added lines or `>= 500` combined added/removed lines as `Info`; `>= 1000` added lines as `Warning`). |
| `INJ-001` | Critical | Injection | Hidden Bidi override and zero-width Unicode characters (Trojan Source). Allows UTF-8 BOM at line 1 column 0 and legitimate emoji ZWJ sequences. |
| `INJ-002` | Critical | Injection | Remote download-and-execute (`curl \| sh`, `iex (irm ...)`), destructive root/home `rm -rf`, `chmod 777`, and obfuscated `eval(atob(...))` / `Function(Buffer.from(...))`. |
| `INJ-003` | Critical | Injection | Disabled TLS/SSL certificate verification (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `rejectUnauthorized: false`, Python HTTP `verify=False`, Go `InsecureSkipVerify: true`, `curl -k`/`--insecure`, `--no-check-certificate`). Skips pure comment lines. |
| `INJ-004` | Warning | Injection | Prompt injection heuristics in newly added lines (e.g. `ignore previous instructions`, `disregard system prompt`, exfiltration directives). Skips test/fixture files. |
| `BLR-001` | Warning | Blast Radius | Changed file count in a single worktree exceeds threshold (default `30`). |
| `BLR-002` | Warning | Blast Radius | Net changed lines (`HEAD` vs working tree + untracked) exceed threshold (default `1500`). |
| `BLR-003` | Warning | Blast Radius | Bulk deletion of `>= 3` test files in a single worktree. |

---

## Requirements & Installation

- **Orca Desktop**: `>= 1.4.248`
- **Git**: Available in `PATH` on the local machine

### Install from the Orca Community Plugin Catalog (Recommended)

Diff Guard is listed in the official [Orca Community Plugins](https://onorca.dev/plugins/) catalog (`guojiageng99.diff-guard`):

1. Open **Settings → Plugins** in Orca Desktop.
2. If you haven't added the community marketplace yet, click **Add marketplace** with URL `https://github.com/stablyai/orca-community-plugins.git` (ref `main`).
3. Search for **Diff Guard** (`guojiageng99.diff-guard`), review the requested permissions, and click **Install**.
4. Open **Diff Guard** from Orca's right sidebar.

### Load Locally for Development

1. Clone this repository to a local folder.
2. Load it in Orca via **Settings → Plugins → Development folders…**, or via the Orca CLI:

```bash
orca plugin dev load /path/to/orca-diff-guard
```

3. Review the requested permissions and approve the printed fingerprint, then open **Diff Guard** in Orca's right sidebar (`orca plugin open local.diff-guard`).

---

## Configuration

All settings are available under **Settings → Plugins → Diff Guard**:

| Setting | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `autoScanOnAgentDone` | boolean | `true` | Automatically rescan the affected worktree after an agent enters `done` or `waiting`. |
| `notifyOnCritical` | boolean | `true` | Show a desktop notification when newly detected critical risks appear. |
| `maxFilesThreshold` | integer | `30` | File-count limit for `BLR-001`. |
| `maxLinesThreshold` | integer | `1500` | Net changed-line limit for `BLR-002`. |
| `enableSensitivePathRule` | boolean | `true` | Enable or disable `SUP-003` auth/security path alerts. |
| `ignorePaths` | string | `""` | Comma-separated path prefixes or globs to exclude (e.g. `docs/, fixtures/**, *.snap`). |

Default vendor/build directories (`node_modules`, `.venv`, `venv`, `__pycache__`, `dist`, `build`, `target`, `.next`, `coverage`, `vendor`, etc.) are automatically skipped.

---

## Coverage Limits & Local Behavior

- **Local Git worktrees only**: Remote SSH/runtime workspaces and plain non-Git folders are gracefully skipped and listed under **Skipped worktrees**. Hidden Orca projects are excluded.
- **File size & count caps**: Untracked text files up to `256 KiB` (at most `500` untracked files per worktree) are read for content scanning; tracked `package.json` manifests are parsed up to `4 MiB` with diff-line fallback above that limit. Binary files (NUL-byte probe) are excluded without marking coverage partial.
- **Boundary safety**: Untracked and working-tree reads verify every ancestor component via `lstat` and canonical `realpath` containment so symlinks and Windows directory junctions pointing outside the repository are rejected and surfaced as partial coverage.

---

## Permissions & Privacy

Diff Guard is open-source (MIT) and makes **no outbound network requests** and **no telemetry calls** of its own (local Git invocations inherit your local Git configuration, such as partial-clone or diff helpers). Because scanning local Git diffs requires invoking the local `git` CLI, Orca classifies it as a `trusted-worker` plugin with the following minimal capabilities:

| Capability | Why It Is Needed |
| :--- | :--- |
| `workspace:read` | List local workspaces and projects (to locate active local Git worktrees and exclude hidden projects) and track the focused workspace. |
| `workspace:write` | Power the **Open File** / **Open Worktree** button (`workspace.open` + `editor.open`). Every path is validated against scanned findings in the current snapshot. |
| `agent:read` | Listen for `agent.status.changed` (`done` / `waiting`) to trigger debounced rescans. |
| `notifications:show` | Alert on newly introduced critical findings (can be disabled in Settings). |
| `storage:own` | Persist non-reversible finding acknowledgement IDs (`SHA-256`) and the last sanitized scan snapshot locally. |
| `settings:own` | Read plugin settings and react automatically when you change thresholds or ignore patterns. |

Exported Markdown reports include file paths, rule details, and sanitized snippets. Recognized credentials are masked automatically—always review exported reports before sharing them externally.

---

## Development & Testing

Zero runtime npm dependencies are required. With Node.js `>= 22` (matching CI on Node 22 & 24) and Orca CLI installed:

```bash
# Run standalone scanner & Git E2E tests (Node built-in test runner)
npm test

# Validate manifest and plugin structure
orca plugin validate .

# Render all declarative panel check scenarios (clean, critical, mixed, partial, empty)
orca plugin check .

# Run full Orca test suite (scanner + worker + panel tests)
orca plugin test .
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on adding new rules and tests, and [SECURITY.md](SECURITY.md) for our security policy.

---

## License

[MIT](LICENSE)
