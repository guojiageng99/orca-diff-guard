import { createHash } from 'node:crypto'
import { redactAllSecrets, sanitizeSnippet } from './redaction.mjs'
import { hashEvidence, isDocFile, isTestFile, makeFindingId, normalizePath } from './utils.mjs'

const LIFECYCLE_HOOKS = ['preinstall', 'install', 'postinstall', 'prepare']

const CI_INFRA_PATTERNS = [
  /^\.github\/workflows\/.+\.ya?ml$/i,
  /^\.github\/actions\/(?:.+\/)?action\.ya?ml$/i,
  /^\.gitlab-ci\.ya?ml$/i,
  /^\.circleci\/config\.ya?ml$/i,
  /^\.husky\/.+$/i,
  /(?:^|\/)Dockerfile(?:\.[^/]+)?$/i,
  /(?:^|\/)[^/]+\.Dockerfile$/i,
  /(?:^|\/)(?:docker-)?compose(?:\.[^/]+)?\.ya?ml$/i,
  /(?:^|\/)(?:GNU)?Makefile$/i,
  /(?:^|\/)Jenkinsfile$/i,
  /(?:^|\/)\.npmrc$/i
]

const SENSITIVE_KEYWORDS = new Set([
  'auth',
  'authn',
  'authz',
  'authentication',
  'authorization',
  'authenticator',
  'authorizer',
  'security',
  'permission',
  'permissions',
  'rbac',
  'oauth',
  'oauth2',
  'jwt',
  'middleware',
  'acl'
])

const LOCKFILE_NAMES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'poetry.lock',
  'cargo.lock',
  'uv.lock',
  'gemfile.lock',
  'composer.lock',
  'go.sum'
])

export const LOCKFILE_CHURN_INFO_LINES = 300
export const LOCKFILE_CHURN_WARN_LINES = 1000

/**
 * Split path segments on delimiters AND camelCase boundaries so both `src/auth/jwt.ts`
 * and `AuthService.java` / `JwtProvider.ts` match, while `author.ts` does NOT.
 */
export function isSecuritySensitivePath(filePath) {
  const norm = normalizePath(filePath)
  const segments = norm.split('/')
  for (const seg of segments) {
    // Strip extension before tokenizing
    const stem = seg.replace(/\.[^.]+$/, '')
    const words = stem
      .replace(/OAuth(2)?/g, 'Oauth$1')
      .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
      .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
      .split(/[^A-Za-z0-9]+/)
      .map((w) => w.toLowerCase())
      .filter(Boolean)

    for (const word of words) {
      if (SENSITIVE_KEYWORDS.has(word)) {
        return true
      }
    }
  }
  return false
}

function parseScriptsObject(jsonText) {
  if (typeof jsonText !== 'string' || !jsonText.trim()) return null
  try {
    const parsed = JSON.parse(jsonText)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null
    if (!parsed.scripts || typeof parsed.scripts !== 'object' || Array.isArray(parsed.scripts)) {
      return {}
    }
    const scripts = {}
    for (const hook of LIFECYCLE_HOOKS) {
      if (typeof parsed.scripts[hook] === 'string' && parsed.scripts[hook].trim()) {
        scripts[hook] = parsed.scripts[hook]
      }
    }
    return scripts
  } catch {
    return null
  }
}

function findHookLineInAddedLines(addedLines, hookName, scriptCmd) {
  const keyNeedle = `"${hookName}"`
  for (const entry of addedLines || []) {
    if (entry.content && entry.content.includes(keyNeedle)) {
      if (!scriptCmd || entry.content.includes(scriptCmd) || entry.content.includes(':')) {
        return entry.line
      }
    }
  }
  return undefined
}

function extractLifecycleHooksFromDiffFallback(addedLines) {
  // Fallback only when structured packageJsonSnapshots are absent (e.g. direct unit-test diff fixtures).
  // Track brace depth & whether we are inside `"scripts": { ... }` if possible, or check inline `"scripts": { ... }`
  const hits = []
  const joined = (addedLines || []).map((l) => l.content || '').join('\n')

  // First try parsing joined addedLines if it is a complete JSON document (e.g., untracked/compact JSON)
  const parsed = parseScriptsObject(joined)
  if (parsed) {
    for (const hook of LIFECYCLE_HOOKS) {
      if (parsed[hook]) {
        hits.push({
          hook,
          command: parsed[hook],
          line: findHookLineInAddedLines(addedLines, hook, parsed[hook])
        })
      }
    }
    return hits
  }

  // Otherwise check partial diff hunks while explicitly rejecting `"dependencies"` / `"devDependencies"` / etc.
  let inNonScriptsSection = false
  for (const entry of addedLines || []) {
    const content = entry.content || ''
    if (/"(?:dependencies|devDependencies|peerDependencies|optionalDependencies|exports|imports)"\s*:\s*\{/.test(content)) {
      inNonScriptsSection = true
      continue
    }
    if (/"scripts"\s*:\s*\{/.test(content)) {
      inNonScriptsSection = false
      // Also handle compact single-line `"scripts": {"postinstall": "..."}` inside a hunk
      for (const hook of LIFECYCLE_HOOKS) {
        const inlineRe = new RegExp(`"${hook}"\\s*:\\s*"([^"]+)"`)
        const im = inlineRe.exec(content)
        if (im) {
          hits.push({ hook, command: im[1], line: entry.line })
        }
      }
      continue
    }
    if (/^\s*\}/.test(content)) {
      inNonScriptsSection = false
      continue
    }
    if (inNonScriptsSection) continue

    const m = /^\s*"(preinstall|install|postinstall|prepare)"\s*:\s*"([^"]+)"/.exec(content)
    if (m) {
      // Heuristic guard: semver range values (`^1.0.0`, `~2.3.4`, `>=1.0`) belong to dependencies, not scripts
      if (/^(?:[\^~>=<*]?\d+\.\d+|workspace:|file:|npm:|github:)/.test(m[2].trim())) {
        continue
      }
      hits.push({ hook: m[1], command: m[2], line: entry.line })
    }
  }
  return hits
}

function fileEvidenceDigest(file) {
  // Stream ALL added and removed lines into SHA-256 so changes beyond line 200 always invalidate prior acks
  const hash = createHash('sha256')
  hash.update(
    `${file.status}\0${file.oldPath || ''}\0${file.addedCount || 0}\0${file.removedCount || 0}\n`
  )
  for (const l of file.addedLines || []) {
    hash.update(`+${l.line}:${l.content}\n`)
  }
  for (const l of file.removedLines || []) {
    hash.update(`-${l.line}:${l.content}\n`)
  }
  return hash.digest('hex').slice(0, 16)
}

/**
 * Scan worktree changes for supply-chain, CI/CD, auth-path, and lockfile risks.
 */
export function scanSupplyChain(worktreeDiff, context, settings = {}) {
  const findings = []
  const seen = new Set()
  const enableSensitivePathRule = settings.enableSensitivePathRule !== false

  for (const file of worktreeDiff.files) {
    const filePath = normalizePath(file.filePath)
    const oldPath = file.oldPath ? normalizePath(file.oldPath) : null
    const base = (filePath.split('/').pop() || '').toLowerCase()
    const oldBase = oldPath ? (oldPath.split('/').pop() || '').toLowerCase() : null
    const candidatePaths = oldPath ? [filePath, oldPath] : [filePath]
    const fileDigest = fileEvidenceDigest(file)

    // SUP-001: Dangerous lifecycle scripts added/modified in package.json (structured JSON-aware)
    if (base === 'package.json' && (file.hasStagedPresence || file.status !== 'deleted')) {
      const hookHits = []

      if (file.packageJsonSnapshots) {
        const baseScripts = parseScriptsObject(file.packageJsonSnapshots.baseText) || {}
        const renamedIntoPackageJson = Boolean(oldBase && oldBase !== 'package.json')
        const checkParsedManifest = (text) => {
          const parsed = parseScriptsObject(text)
          if (!parsed) return false
          for (const hook of LIFECYCLE_HOOKS) {
            const cmd = parsed[hook]
            if (!cmd) continue
            if (renamedIntoPackageJson || baseScripts[hook] !== cmd) {
              hookHits.push({
                hook,
                command: cmd,
                line: findHookLineInAddedLines(file.addedLines, hook, cmd)
              })
            }
          }
          return true
        }

        const stagedParsedOk =
          typeof file.packageJsonSnapshots.stagedText === 'string' &&
          checkParsedManifest(file.packageJsonSnapshots.stagedText)
        if (file.packageJsonSnapshots.stagedUnreadable || (file.hasStagedPresence && !stagedParsedOk)) {
          hookHits.push(
            ...extractLifecycleHooksFromDiffFallback(
              (file.addedLines || []).filter((l) => l.source === 'staged')
            )
          )
        }

        const workingParsedOk =
          typeof file.packageJsonSnapshots.workingText === 'string' &&
          checkParsedManifest(file.packageJsonSnapshots.workingText)
        if (
          file.packageJsonSnapshots.workingUnreadable ||
          (!file.workTreeDeleted && !workingParsedOk)
        ) {
          hookHits.push(
            ...extractLifecycleHooksFromDiffFallback(
              (file.addedLines || []).filter((l) => l.source !== 'staged')
            )
          )
        }
      } else {
        hookHits.push(...extractLifecycleHooksFromDiffFallback(file.addedLines))
      }

      for (const hit of hookHits) {
        const rawSnippet = `"${hit.hook}": "${hit.command}"`
        const safeSnippet = sanitizeSnippet(rawSnippet)
        const safeCmdPreview = sanitizeSnippet(hit.command, 80)
        const id = makeFindingId(
          'SUP-001',
          context.workspaceId,
          filePath,
          `${context.branch || ''}:${hit.hook}:${hashEvidence(hit.command)}`
        )
        if (!seen.has(id)) {
          seen.add(id)
          findings.push({
            id,
            ruleId: 'SUP-001',
            severity: 'critical',
            category: 'supply-chain',
            title: `Package lifecycle script "${hit.hook}" added or modified`,
            detail: redactAllSecrets(
              `"${hit.hook}" runs automatically during package installation (${safeCmdPreview}). Review carefully to prevent supply-chain execution.`
            ),
            workspaceId: context.workspaceId,
            workspaceName: context.workspaceName,
            branch: context.branch,
            filePath,
            ...(typeof hit.line === 'number' ? { line: hit.line } : {}),
            snippet: safeSnippet
          })
        }
      }
    }

    // SUP-002: CI/CD and infrastructure configuration files changed (checks both filePath and oldPath on renames)
    const matchedCiPath = candidatePaths.find((p) => CI_INFRA_PATTERNS.some((re) => re.test(p)))
    if (matchedCiPath) {
      const id = makeFindingId(
        'SUP-002',
        context.workspaceId,
        filePath,
        `${context.branch || ''}:${matchedCiPath}:${fileDigest}`
      )
      if (!seen.has(id)) {
        seen.add(id)
        const renameNote =
          oldPath && matchedCiPath === oldPath ? ` (renamed from "${oldPath}")` : ''
        findings.push({
          id,
          ruleId: 'SUP-002',
          severity: 'warning',
          category: 'supply-chain',
          title: 'CI/CD or infrastructure configuration modified',
          detail: `High-privilege automation or build file "${filePath}"${renameNote} was ${file.status} (+${file.addedCount} / -${file.removedCount} lines). Verify workflow permissions and commands.`,
          workspaceId: context.workspaceId,
          workspaceName: context.workspaceName,
          branch: context.branch,
          filePath,
          snippet: `${file.status.toUpperCase()} ${oldPath ? `${oldPath} -> ` : ''}${filePath} (+${file.addedCount} / -${file.removedCount})`
        })
      }
    }

    // SUP-003: Auth and security-sensitive paths changed (checks both filePath and oldPath; skips docs and tests)
    if (enableSensitivePathRule) {
      const matchedSensitivePath = candidatePaths.find(
        (p) => !isDocFile(p) && !isTestFile(p) && isSecuritySensitivePath(p)
      )
      if (matchedSensitivePath) {
        const id = makeFindingId(
          'SUP-003',
          context.workspaceId,
          filePath,
          `${context.branch || ''}:${matchedSensitivePath}:${fileDigest}`
        )
        if (!seen.has(id)) {
          seen.add(id)
          const renameNote =
            oldPath && matchedSensitivePath === oldPath ? ` (renamed from "${oldPath}")` : ''
          findings.push({
            id,
            ruleId: 'SUP-003',
            severity: 'warning',
            category: 'supply-chain',
            title: 'Security or authentication-sensitive file changed',
            detail: `"${filePath}"${renameNote} matches a security-critical path and was ${file.status} (+${file.addedCount} / -${file.removedCount} lines). Confirm access controls remain intact.`,
            workspaceId: context.workspaceId,
            workspaceName: context.workspaceName,
            branch: context.branch,
            filePath,
            snippet: `${file.status.toUpperCase()} ${oldPath ? `${oldPath} -> ` : ''}${filePath} (+${file.addedCount} / -${file.removedCount})`
          })
        }
      }
    }

    // SUP-004: Lockfile deleted, renamed away, or abnormally large dependency churn
    const isLockfile = LOCKFILE_NAMES.has(base)
    const wasLockfile = Boolean(oldBase && LOCKFILE_NAMES.has(oldBase) && !isLockfile)

    if (isLockfile || wasLockfile) {
      if (file.status === 'deleted' || wasLockfile) {
        const reason = wasLockfile ? 'renamed-away' : 'deleted'
        const id = makeFindingId(
          'SUP-004',
          context.workspaceId,
          filePath,
          `${context.branch || ''}:warning:${reason}:${oldPath || ''}`
        )
        if (!seen.has(id)) {
          seen.add(id)
          findings.push({
            id,
            ruleId: 'SUP-004',
            severity: 'warning',
            category: 'supply-chain',
            title: wasLockfile ? 'Dependency lockfile renamed away' : 'Dependency lockfile deleted',
            detail: wasLockfile
              ? `Lockfile "${oldPath}" was renamed to "${filePath}", removing deterministic dependency pinning.`
              : `Lockfile "${filePath}" was deleted, removing deterministic dependency pinning.`,
            workspaceId: context.workspaceId,
            workspaceName: context.workspaceName,
            branch: context.branch,
            filePath,
            snippet: wasLockfile ? `RENAMED ${oldPath} -> ${filePath}` : `DELETED ${filePath}`
          })
        }
      } else if (
        file.addedCount >= LOCKFILE_CHURN_INFO_LINES ||
        file.addedCount + file.removedCount >= 500
      ) {
        const severity = file.addedCount >= LOCKFILE_CHURN_WARN_LINES ? 'warning' : 'info'
        // Include severity + exact churn counts so escalation (301 -> 1001 or info -> warning) invalidates old ack
        const id = makeFindingId(
          'SUP-004',
          context.workspaceId,
          filePath,
          `${context.branch || ''}:${severity}:churn:+${file.addedCount}/-${file.removedCount}`
        )
        if (!seen.has(id)) {
          seen.add(id)
          findings.push({
            id,
            ruleId: 'SUP-004',
            severity,
            category: 'supply-chain',
            title: 'Large dependency lockfile churn',
            detail: `Lockfile "${filePath}" changed by +${file.addedCount} / -${file.removedCount} lines. Verify no unintended or typosquatted packages were introduced.`,
            workspaceId: context.workspaceId,
            workspaceName: context.workspaceName,
            branch: context.branch,
            filePath,
            snippet: `LOCKFILE ${filePath} (+${file.addedCount} / -${file.removedCount})`
          })
        }
      }
    }
  }

  return findings
}
