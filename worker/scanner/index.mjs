import { scanBlastRadius } from './blast-radius.mjs'
import { collectWorktreeChanges } from './git.mjs'
import { scanInjection } from './injection.mjs'
import { sanitizeFinding } from './redaction.mjs'
import { scanSecrets } from './secrets.mjs'
import { scanSupplyChain } from './supply-chain.mjs'
import { mapWithConcurrency, parseIgnorePatterns } from './utils.mjs'

const FLEET_SCAN_CONCURRENCY = 4

const SEVERITY_RANK = {
  critical: 0,
  warning: 1,
  info: 2
}

/**
 * Return true when an Orca workspace row lives on the local machine.
 */
export function isLocalWorkspace(workspace) {
  if (!workspace || !workspace.path) return false
  return workspace.hostId === null || workspace.hostId === undefined || workspace.hostId === 'local'
}

/**
 * Build a clear display name including project prefix when distinct from worktree name.
 */
export function formatWorkspaceName(workspace) {
  const name = String(workspace?.name || '').trim() || 'workspace'
  const project = String(workspace?.project || '').trim()
  if (project && project.toLowerCase() !== name.toLowerCase()) {
    return `${project} / ${name}`
  }
  return name
}

/**
 * Sort findings: active before acknowledged, critical -> warning -> info, then workspace & file path.
 */
export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const ackDiff = Number(Boolean(a.acknowledged)) - Number(Boolean(b.acknowledged))
    if (ackDiff !== 0) return ackDiff
    const sevDiff = (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9)
    if (sevDiff !== 0) return sevDiff
    const wsDiff = String(a.workspaceName || '').localeCompare(String(b.workspaceName || ''))
    if (wsDiff !== 0) return wsDiff
    const fileDiff = String(a.filePath || '').localeCompare(String(b.filePath || ''))
    if (fileDiff !== 0) return fileDiff
    return (a.line ?? 0) - (b.line ?? 0)
  })
}

/**
 * Compute authoritative snapshot status from coverage metadata.
 */
export function computeScanStatus({
  worktrees = [],
  failedWorktrees = [],
  discoveryTruncated = false
}) {
  if (worktrees.length === 0 && failedWorktrees.length === 0 && !discoveryTruncated) {
    return 'no-worktrees'
  }
  const hasPartialSkips = worktrees.some((wt) => (wt.partialSkippedFilesCount || 0) > 0)
  if (failedWorktrees.length > 0 || discoveryTruncated || hasPartialSkips) {
    return 'partial'
  }
  return 'complete'
}

/**
 * Scan a single local Git worktree and return its summary, findings, or skip/failure metadata.
 */
export async function scanWorktree(workspace, options = {}) {
  const settings = options.settings || {}
  const acknowledgedSet =
    options.acknowledgedIds instanceof Set
      ? options.acknowledgedIds
      : new Set(options.acknowledgedIds || [])
  const ignorePatterns = parseIgnorePatterns(settings.ignorePaths)
  const displayName = formatWorkspaceName(workspace)

  if (!isLocalWorkspace(workspace)) {
    return {
      skipped: {
        id: workspace.id,
        name: displayName,
        branch: workspace.branch ?? null,
        hostId: workspace.hostId ?? 'remote',
        reason: 'Remote workspace (only local Git worktrees support static diff scanning).'
      },
      failed: null,
      summary: null,
      findings: []
    }
  }

  let diff
  try {
    diff = await collectWorktreeChanges(workspace.path, {
      ignorePatterns,
      workspaceKind: workspace.kind
    })
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err)
    const reason = err?.probeKind ? rawMsg : `Unable to read Git status: ${rawMsg}`
    return {
      skipped: null,
      failed: {
        id: workspace.id,
        name: displayName,
        branch: workspace.branch ?? null,
        hostId: workspace.hostId ?? 'local',
        reason
      },
      summary: null,
      findings: []
    }
  }

  if (!diff.isGitRepo) {
    return {
      skipped: {
        id: workspace.id,
        name: displayName,
        branch: workspace.branch ?? null,
        hostId: workspace.hostId ?? 'local',
        reason: 'Not a Git repository.'
      },
      failed: null,
      summary: null,
      findings: []
    }
  }

  const context = {
    workspaceId: workspace.id,
    workspaceName: displayName,
    branch: workspace.branch ?? null
  }

  const rawFindings = [
    ...scanSecrets(diff, context),
    ...scanSupplyChain(diff, context, settings),
    ...scanInjection(diff, context),
    ...scanBlastRadius(diff, context, settings)
  ]

  // Centralized final redaction pass guarantees ZERO secret leaks across SEC, SUP, INJ, and BLR findings
  const findings = rawFindings.map((f) =>
    sanitizeFinding({
      ...f,
      acknowledged: acknowledgedSet.has(f.id)
    })
  )

  const active = findings.filter((f) => !f.acknowledged)

  const summary = {
    id: workspace.id,
    name: displayName,
    branch: workspace.branch ?? null,
    path: workspace.path,
    scannedAt: Date.now(),
    totalFiles: diff.totalFiles,
    totalAddedLines: diff.totalAddedLines,
    totalRemovedLines: diff.totalRemovedLines,
    criticalCount: active.filter((f) => f.severity === 'critical').length,
    warningCount: active.filter((f) => f.severity === 'warning').length,
    infoCount: active.filter((f) => f.severity === 'info').length,
    acknowledgedCount: findings.length - active.length,
    skippedFilesCount: diff.skippedFilesCount || 0,
    partialSkippedFilesCount: diff.partialSkippedFilesCount || 0,
    skippedFileReasons: diff.skippedFileReasons || {},
    skippedFileSamples: diff.skippedFileSamples || {}
  }

  return {
    skipped: null,
    failed: null,
    summary,
    findings
  }
}

/**
 * Scan all workspaces in an Orca fleet with bounded concurrency and explicit coverage status.
 */
export async function scanFleet(workspaces, options = {}) {
  const results = await mapWithConcurrency(
    workspaces || [],
    FLEET_SCAN_CONCURRENCY,
    (ws) => scanWorktree(ws, options)
  )

  const worktrees = []
  const skippedWorktrees = []
  const failedWorktrees = []
  const allFindings = []

  for (const res of results) {
    if (res.failed) {
      failedWorktrees.push(res.failed)
    } else if (res.skipped) {
      skippedWorktrees.push(res.skipped)
    } else if (res.summary) {
      worktrees.push(res.summary)
      for (const f of res.findings) {
        allFindings.push(f)
      }
    }
  }

  const findings = sortFindings(allFindings)
  const active = findings.filter((f) => !f.acknowledged)
  const discoveryTruncated = Boolean(options.discoveryTruncated)
  const status = computeScanStatus({ worktrees, failedWorktrees, discoveryTruncated })
  const skippedFilesTotal = worktrees.reduce((sum, wt) => sum + (wt.partialSkippedFilesCount || 0), 0)

  return {
    status,
    scannedAt: Date.now(),
    discoveryTruncated,
    worktrees,
    skippedWorktrees,
    failedWorktrees,
    skippedFilesTotal,
    findings,
    counts: {
      critical: active.filter((f) => f.severity === 'critical').length,
      warning: active.filter((f) => f.severity === 'warning').length,
      info: active.filter((f) => f.severity === 'info').length,
      acknowledged: findings.length - active.length,
      totalActive: active.length
    }
  }
}
