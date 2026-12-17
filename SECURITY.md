# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Security Model & Guarantees

Diff Guard runs locally inside Orca's `trusted-worker` Node.js process and makes no outbound network requests or telemetry calls of its own (invoking the local `git` CLI inherits your local Git configuration, such as configured diff helpers or partial-clone fetches).

Core defensive invariants maintained by the codebase:

- **Command injection prevention**: All Git invocations from Diff Guard use `node:child_process` `execFile('git', args, ...)` with explicit argument arrays and fixed diff prefixes (`--src-prefix=a/`, `--dst-prefix=b/`), avoiding shell command interpolation in the plugin.
- **Workspace boundary enforcement**: Untracked and working-tree file reads check every ancestor directory with `lstat` and verify canonical `realpath` containment inside the resolved Git repository root, rejecting symlinks and Windows directory junctions pointing outside the repository.
- **Centralized credential masking**: Detected secrets, private-key blocks, database URI passwords, and recognizable credential assignments (including RFC 8259 / Unicode JSON escapes) are masked centrally across finding text, local plugin storage, IPC events, and exported Markdown reports. Masking is heuristic and defense-in-depth—always inspect exported reports before sharing externally.
- **Path-validated editor opening**: `guard.openFile` validates that both `workspaceId` and the relative `filePath` match a finding in the latest scan snapshot before calling Orca's `workspace.open` / `editor.open`.
- **Fail-honest coverage**: Workspace discovery failures, missing/broken worktrees, and capped/oversized files produce `failed` or `partial` status instead of a clean verdict.

## Reporting a Vulnerability

If you discover a security vulnerability in Diff Guard (such as command injection, workspace boundary bypass, credential redaction bypass, or unsafe manifest behavior):

1. **Do not** open a public GitHub issue with exploit details.
2. Please use GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" under the repository's **Security** tab) so maintainers can investigate and prepare a fix before public disclosure.
3. Include a minimal reproduction (using synthetic credentials only), affected version, OS/Node/Git version, and expected vs. observed behavior.

We aim to acknowledge security reports within 72 hours and ship a verified fix with regression tests as quickly as possible.
