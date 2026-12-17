// Pure shared scope resolution and Markdown report formatter used by BOTH the panel and worker.
// Contains zero Node built-ins so Orca's build-less TSX panel and Node worker share one source of truth.

function escapeCell(value) {
  return String(value ?? '-')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
}

const SKIP_REASON_LABELS = {
  'too-large': 'oversized file(s) (>256 KiB)',
  'untracked-limit': 'untracked file(s) beyond 500-file cap',
  'unsafe-path': 'file(s) skipped due to symlink/junction boundary',
  unreadable: 'unreadable file(s)',
  binary: 'binary file(s) excluded'
}

export function formatSkipReasonLabel(reason) {
  return SKIP_REASON_LABELS[reason] || `${reason} file(s)`
}

function formatLocation(finding) {
  const base = finding.filePath || '.'
  return typeof finding.line === 'number' ? `${base}:${finding.line}` : base
}

/**
 * Resolve a requested/persisted scope selector consistently for both UI rendering and report export.
 */
export function resolveScope(snapshot, rawScope) {
  const worktrees = snapshot?.worktrees || []
  const focusedId = snapshot?.focusedWorkspaceId ?? null
  const validIds = new Set(worktrees.map((w) => w.id))
  const requested = rawScope || 'all'

  if (requested === 'all') {
    return {
      effectiveScope: 'all',
      targetWorkspaceId: null,
      scopeLabel: 'All Worktrees',
      isFallback: false
    }
  }

  if (requested === 'focused') {
    if (focusedId && validIds.has(focusedId)) {
      const wt = worktrees.find((w) => w.id === focusedId)
      return {
        effectiveScope: 'focused',
        targetWorkspaceId: focusedId,
        scopeLabel: wt ? wt.name : 'Focused Worktree',
        isFallback: false
      }
    }
    return {
      effectiveScope: 'all',
      targetWorkspaceId: null,
      scopeLabel: 'All Worktrees',
      isFallback: true
    }
  }

  if (validIds.has(requested)) {
    const wt = worktrees.find((w) => w.id === requested)
    return {
      effectiveScope: requested,
      targetWorkspaceId: requested,
      scopeLabel: wt ? wt.name : requested,
      isFallback: false
    }
  }

  return {
    effectiveScope: 'all',
    targetWorkspaceId: null,
    scopeLabel: 'All Worktrees',
    isFallback: true
  }
}

/**
 * Generate a redacted, coverage-honest Markdown audit report.
 */
export function generateSharedMarkdownReport(snapshot, options = {}) {
  const resolved = resolveScope(snapshot, options.scope || options.workspaceId || 'all')
  const targetId = resolved.targetWorkspaceId
  const isScoped = targetId !== null

  const scopedWorktrees = isScoped
    ? (snapshot.worktrees || []).filter((w) => w.id === targetId)
    : snapshot.worktrees || []

  const scopedFindings = isScoped
    ? (snapshot.findings || []).filter((f) => f.workspaceId === targetId)
    : snapshot.findings || []

  const scopedSkipped = isScoped
    ? (snapshot.skippedWorktrees || []).filter((s) => s.id === targetId)
    : snapshot.skippedWorktrees || []

  const scopedFailed = isScoped
    ? (snapshot.failedWorktrees || []).filter((s) => s.id === targetId)
    : snapshot.failedWorktrees || []

  const scannedAtIso = new Date(snapshot.scannedAt || Date.now()).toISOString()
  const active = scopedFindings.filter((f) => !f.acknowledged)
  const acknowledged = scopedFindings.filter((f) => f.acknowledged)

  const criticalCount = active.filter((f) => f.severity === 'critical').length
  const warningCount = active.filter((f) => f.severity === 'warning').length
  const infoCount = active.filter((f) => f.severity === 'info').length

  const skippedFilesTotal = scopedWorktrees.reduce(
    (sum, wt) => sum + (wt.partialSkippedFilesCount || 0),
    0
  )

  const scanError = snapshot.scanError || null

  // Compute scope-accurate status:
  // - Global discovery failure (`failed` / `scanError`) affects every scope
  // - Scoped view does NOT inherit unrelated fleet-level partial coverage or skipped files
  let effectiveStatus = 'complete'
  if (snapshot.status === 'failed' || scanError) {
    effectiveStatus = 'failed'
  } else if (
    scopedWorktrees.length === 0 &&
    scopedFailed.length === 0 &&
    (isScoped || !snapshot.discoveryTruncated)
  ) {
    effectiveStatus = 'no-worktrees'
  } else if (
    scopedFailed.length > 0 ||
    skippedFilesTotal > 0 ||
    (!isScoped && (snapshot.discoveryTruncated || snapshot.status === 'partial'))
  ) {
    effectiveStatus = 'partial'
  }

  const lines = [
    '# Diff Guard Security Audit Report',
    '',
    `- **Generated**: ${scannedAtIso}`,
    `- **Scope**: ${resolved.scopeLabel}`,
    `- **Scan Status**: ${effectiveStatus}`,
    ...(scanError ? [`- **Scan Error**: ${scanError}`] : []),
    `- **Worktrees Scanned**: ${scopedWorktrees.length}`,
    `- **Failed Worktrees**: ${scopedFailed.length}`,
    `- **Skipped Worktrees**: ${scopedSkipped.length}`,
    `- **Active Findings**: ${criticalCount} Critical, ${warningCount} Warning, ${infoCount} Info`,
    `- **Acknowledged Findings**: ${acknowledged.length}`,
    ''
  ]

  if (snapshot.discoveryTruncated && !isScoped) {
    lines.push(
      '> **Coverage Warning**: Orca workspace discovery was truncated; some worktrees may not have been scanned.',
      ''
    )
  }

  if (effectiveStatus === 'partial' || effectiveStatus === 'failed') {
    lines.push(
      '> **Coverage Warning**: Scan coverage was incomplete (failed worktrees or capped/unreadable files). Zero active findings does NOT guarantee a clean repository.',
      ''
    )
  }

  lines.push(
    '> Recognized credentials are masked automatically. Review this report before sharing it externally.',
    ''
  )

  if (scopedWorktrees.length > 0) {
    lines.push('## Worktree Summary', '')
    lines.push(
      '| Worktree | Branch | Files | Lines (+/-) | Critical | Warning | Info | Coverage Skips | Binary Excluded |'
    )
    lines.push('| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |')
    for (const wt of scopedWorktrees) {
      const covSkips = wt.partialSkippedFilesCount || 0
      const binSkips = wt.skippedFileReasons?.binary || 0
      lines.push(
        `| ${escapeCell(wt.name)} | ${escapeCell(wt.branch || 'detached')} | ${wt.totalFiles} | +${wt.totalAddedLines} / -${wt.totalRemovedLines} | ${wt.criticalCount} | ${wt.warningCount} | ${wt.infoCount} | ${covSkips} | ${binSkips} |`
      )
    }
    lines.push('')
  }

  const worktreesWithSkips = scopedWorktrees.filter(
    (wt) => (wt.partialSkippedFilesCount || 0) > 0 || (wt.skippedFileReasons?.binary || 0) > 0
  )
  if (worktreesWithSkips.length > 0) {
    lines.push('## Coverage Details', '')
    for (const wt of worktreesWithSkips) {
      lines.push(`- **${escapeCell(wt.name)}**`)
      for (const [reason, count] of Object.entries(wt.skippedFileReasons || {})) {
        if (!count) continue
        lines.push(`  - ${count} ${formatSkipReasonLabel(reason)}`)
        const samples = wt.skippedFileSamples?.[reason] || []
        if (samples.length > 0) {
          lines.push(`    - Examples: ${samples.map((p) => `\`${escapeCell(p)}\``).join(', ')}`)
        }
      }
    }
    lines.push(
      '',
      '_Scan limits: untracked text files <= 256 KiB; up to 500 untracked files read per worktree; tracked `package.json` <= 4 MiB._',
      ''
    )
  }

  if (scopedFailed.length > 0) {
    lines.push('## Failed Worktrees', '')
    for (const fail of scopedFailed) {
      lines.push(
        `- **${escapeCell(fail.name)}** (${escapeCell(fail.hostId || 'local')}): ${escapeCell(fail.reason)}`
      )
    }
    lines.push('')
  }

  if (scopedSkipped.length > 0) {
    lines.push('## Skipped Worktrees', '')
    for (const skip of scopedSkipped) {
      lines.push(
        `- **${escapeCell(skip.name)}** (${escapeCell(skip.hostId || 'local')}): ${escapeCell(skip.reason)}`
      )
    }
    lines.push('')
  }

  if (active.length === 0) {
    lines.push('## Active Findings', '')
    if (effectiveStatus === 'no-worktrees') {
      lines.push('No local Git worktrees were available to scan in this scope.', '')
    } else if (effectiveStatus === 'partial' || effectiveStatus === 'failed') {
      lines.push(
        '0 active findings in the portions scanned, but scan coverage was incomplete. Resolve the failed or skipped items above before treating this scope as clean.',
        ''
      )
    } else {
      lines.push(
        isScoped
          ? `Worktree "${resolved.scopeLabel}" passed Diff Guard checks with 0 active findings.`
          : 'All scanned local worktrees passed Diff Guard checks with 0 active findings.',
        ''
      )
    }
  } else {
    lines.push('## Active Findings', '')
    for (const severity of ['critical', 'warning', 'info']) {
      const group = active.filter((f) => f.severity === severity)
      if (group.length === 0) continue
      lines.push(`### ${severity.toUpperCase()} (${group.length})`, '')
      for (const f of group) {
        const branchLabel = f.branch ? ` (${f.branch})` : ''
        lines.push(`- **[${f.ruleId}] ${f.title}**`)
        lines.push(`  - Worktree: \`${f.workspaceName}${branchLabel}\``)
        lines.push(`  - Location: \`${formatLocation(f)}\``)
        lines.push(`  - Detail: ${f.detail}`)
        if (f.snippet) {
          lines.push('  ```text')
          for (const snippetLine of String(f.snippet).split(/\r?\n/)) {
            lines.push(`  ${snippetLine}`)
          }
          lines.push('  ```')
        }
      }
      lines.push('')
    }
  }

  if (acknowledged.length > 0) {
    lines.push(`## Acknowledged Findings (${acknowledged.length})`, '')
    for (const f of acknowledged) {
      lines.push(
        `- [${f.severity.toUpperCase()}] **${f.ruleId}** \`${f.workspaceName}\` — \`${formatLocation(f)}\`: ${f.title}`
      )
    }
    lines.push('')
  }

  return `${lines.join('\n').trimEnd()}\n`
}
