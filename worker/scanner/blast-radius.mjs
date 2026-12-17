import { hashEvidence, isTestFile, makeFindingId, normalizePath } from './utils.mjs'

export const DEFAULT_MAX_FILES_THRESHOLD = 30
export const DEFAULT_MAX_LINES_THRESHOLD = 1500
export const DEFAULT_MIN_DELETED_TESTS = 3

/**
 * Scan worktree-level change metrics for out-of-scope blast radius and mass test deletion.
 */
export function scanBlastRadius(worktreeDiff, context, settings = {}) {
  const findings = []

  const maxFilesThreshold =
    Number.isFinite(settings.maxFilesThreshold) && settings.maxFilesThreshold > 0
      ? Math.floor(settings.maxFilesThreshold)
      : DEFAULT_MAX_FILES_THRESHOLD

  const maxLinesThreshold =
    Number.isFinite(settings.maxLinesThreshold) && settings.maxLinesThreshold > 0
      ? Math.floor(settings.maxLinesThreshold)
      : DEFAULT_MAX_LINES_THRESHOLD

  const minDeletedTests =
    Number.isFinite(settings.minDeletedTests) && settings.minDeletedTests > 0
      ? Math.floor(settings.minDeletedTests)
      : DEFAULT_MIN_DELETED_TESTS

  // BLR-001: Too many files changed in a single worktree
  // Fingerprint includes actual file count so growing blast radius invalidates prior acknowledgements
  if (worktreeDiff.totalFiles > maxFilesThreshold) {
    findings.push({
      id: makeFindingId(
        'BLR-001',
        context.workspaceId,
        '.',
        `${context.branch || ''}:files=${worktreeDiff.totalFiles}:limit=${maxFilesThreshold}`
      ),
      ruleId: 'BLR-001',
      severity: 'warning',
      category: 'blast-radius',
      title: `Large blast radius: ${worktreeDiff.totalFiles} files changed`,
      detail: `Worktree "${context.workspaceName}" modifies ${worktreeDiff.totalFiles} files, exceeding the configured threshold of ${maxFilesThreshold}. Confirm the agent stayed within task scope.`,
      workspaceId: context.workspaceId,
      workspaceName: context.workspaceName,
      branch: context.branch,
      filePath: '.',
      snippet: `${worktreeDiff.totalFiles} files changed (limit: ${maxFilesThreshold})`
    })
  }

  // BLR-002: Too many net lines changed in a single worktree
  if (worktreeDiff.totalChangedLines > maxLinesThreshold) {
    findings.push({
      id: makeFindingId(
        'BLR-002',
        context.workspaceId,
        '.',
        `${context.branch || ''}:lines=+${worktreeDiff.totalAddedLines}/-${worktreeDiff.totalRemovedLines}:limit=${maxLinesThreshold}`
      ),
      ruleId: 'BLR-002',
      severity: 'warning',
      category: 'blast-radius',
      title: `Large diff volume: ${worktreeDiff.totalChangedLines} lines changed`,
      detail: `Worktree "${context.workspaceName}" has +${worktreeDiff.totalAddedLines} / -${worktreeDiff.totalRemovedLines} lines (${worktreeDiff.totalChangedLines} total), exceeding the threshold of ${maxLinesThreshold}.`,
      workspaceId: context.workspaceId,
      workspaceName: context.workspaceName,
      branch: context.branch,
      filePath: '.',
      snippet: `+${worktreeDiff.totalAddedLines} / -${worktreeDiff.totalRemovedLines} lines (limit: ${maxLinesThreshold})`
    })
  }

  // BLR-003: Bulk deletion of test files
  const deletedTests = worktreeDiff.files
    .filter((f) => f.status === 'deleted' && isTestFile(f.filePath))
    .map((f) => normalizePath(f.filePath))
    .sort()

  if (deletedTests.length >= minDeletedTests) {
    const preview = deletedTests.slice(0, 6).join('\n')
    const overflow =
      deletedTests.length > 6 ? `\n... and ${deletedTests.length - 6} more` : ''
    findings.push({
      id: makeFindingId(
        'BLR-003',
        context.workspaceId,
        deletedTests[0],
        `${context.branch || ''}:${hashEvidence(deletedTests.join('|'))}`
      ),
      ruleId: 'BLR-003',
      severity: 'warning',
      category: 'blast-radius',
      title: `Bulk test deletion detected (${deletedTests.length} test files deleted)`,
      detail: `Worktree "${context.workspaceName}" deletes ${deletedTests.length} test files. Verify tests were not removed to bypass failing assertions.`,
      workspaceId: context.workspaceId,
      workspaceName: context.workspaceName,
      branch: context.branch,
      filePath: deletedTests[0],
      snippet: `${preview}${overflow}`
    })
  }

  return findings
}
