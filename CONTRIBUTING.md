# Contributing to Diff Guard

Thank you for your interest in contributing to **Diff Guard**! Bug reports, false-positive reports, rule improvements, and pull requests are all welcome.

## Development Setup

Diff Guard has **zero runtime dependencies** and uses Orca's build-less TSX panel + Node.js ESM worker architecture.

Prerequisites:
- Node.js `>= 22` (matches CI matrix on Node 22 & 24)
- Git
- [Stably AI Orca](https://github.com/stablyai/orca) `>= 1.4.248` (for `orca plugin validate`, `check`, `test`, and live dev loading)

```bash
# Generate local TypeScript typings (ignored by Git)
orca plugin types .

# Run scanner unit & temporary Git E2E tests
npm test

# Validate manifest and render all panel scenarios
orca plugin validate .
orca plugin check .

# Run the full Orca test suite (panel + worker + scanner)
orca plugin test .
```

## Project Layout

```text
orca-plugin.json              # Orca Manifest v2 (id: "diff-guard")
src/
  protocol.ts                 # Shared Panel <-> Worker types & request contracts
  panel.tsx                   # Build-less declarative TSX sidebar UI
  panel.check.ts              # Multi-scenario render checks (clean/critical/mixed/partial/empty)
  format-report.ts            # Typed panel wrapper around src/report-shared.mjs
  report-shared.mjs           # Pure shared scope resolver & Markdown report formatter
  panel.test.tsx              # Panel interaction tests (`orca plugin test`)
  worker.test.ts              # Worker concurrency, error-handling & host API tests
worker/
  main.mjs                    # Worker entrypoint, status bar, debounce & serialized state
  scanner/
    index.mjs                 # Fleet/worktree orchestration & ScanStatus classification
    git.mjs                   # Safe execFile('git', ...) wrapper, diff parser & boundary checks
    redaction.mjs             # Centralized, idempotent, JSON-escape-aware credential masking
    secrets.mjs               # SEC-* rules
    supply-chain.mjs          # SUP-* rules
    injection.mjs             # INJ-* rules
    blast-radius.mjs          # BLR-* rules
    report.mjs                # Worker report entrypoint + defense-in-depth redaction pass
    utils.mjs                 # Path normalization, evidence hashing, concurrency & globs
tests/                        # Node built-in `node:test` suites
```

## Engineering & Security Invariants

Every pull request must uphold these invariants:

1. **Zero shell interpolation**: Invoke external processes strictly via `execFile('git', args, { cwd })` with argument arrays. Never use `exec` or construct shell command strings.
2. **Zero secret leakage**: Any new rule or snippet formatter must pass through centralized redaction (`worker/scanner/redaction.mjs`). Never commit real credentials in tests—construct synthetic test fixtures via string concatenation so push protection is never tripped.
3. **Honest coverage verdicts**: Discovery errors, unreadable/capped files, or broken Git metadata must surface as `partial` or `failed`—never silently produce a `complete` / `Clean` verdict.
4. **Canonical workspace boundaries**: Filesystem reads must reject symlinks/junctions escaping the repository root.
5. **No unbounded spread or concurrency**: Use `appendAll()` instead of `arr.push(...largeArray)` and keep file/fleet concurrency bounded.
6. **Zero runtime dependencies & zero telemetry**: Keep `package.json` free of runtime `dependencies` and make no outbound network calls.

## Adding or Tuning a Detection Rule

When proposing a new rule or fixing a false positive:

1. Include **positive test cases** demonstrating detection across staged, unstaged, and untracked changes where applicable.
2. Include **negative (false-positive) test cases** (placeholders, documentation, comments, or benign lookalikes).
3. Include a **redaction assertion** confirming raw synthetic secrets do not appear anywhere in the serialized snapshot or exported Markdown report.
4. Update the rule reference table in `README.md`.

## Pull Request Checklist

- [ ] `npm test` passes (all positive, negative, and Git E2E tests)
- [ ] `orca plugin validate .` passes
- [ ] `orca plugin check .` passes with 0 errors and 0 dropped props
- [ ] `orca plugin test .` passes
- [ ] No real secrets, personal machine paths, or `.orca/` artifacts committed
