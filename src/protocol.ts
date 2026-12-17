// Shared Panel <-> Worker contract for Diff Guard.
export type Severity = 'critical' | 'warning' | 'info'
export type Category = 'secret' | 'supply-chain' | 'injection' | 'blast-radius'
export type ScanStatus = 'complete' | 'partial' | 'failed' | 'no-worktrees'

export interface Finding {
  id: string
  ruleId: string
  severity: Severity
  category: Category
  title: string
  detail: string
  workspaceId: string
  workspaceName: string
  branch: string | null
  filePath: string
  line?: number
  snippet?: string
  acknowledged: boolean
}

export interface WorktreeSummary {
  id: string
  name: string
  branch: string | null
  path: string
  scannedAt?: number
  totalFiles: number
  totalAddedLines: number
  totalRemovedLines: number
  criticalCount: number
  warningCount: number
  infoCount: number
  acknowledgedCount: number
  skippedFilesCount?: number
  partialSkippedFilesCount?: number
  skippedFileReasons?: Record<string, number>
  skippedFileSamples?: Record<string, string[]>
}

export interface SkippedWorktree {
  id: string
  name: string
  branch: string | null
  hostId: string
  reason: string
}

export interface ScanCounts {
  critical: number
  warning: number
  info: number
  acknowledged: number
  totalActive: number
}

export interface ScanSnapshot {
  status: ScanStatus
  scanError?: string | null
  scannedAt: number
  discoveryTruncated: boolean
  worktrees: WorktreeSummary[]
  skippedWorktrees: SkippedWorktree[]
  failedWorktrees: SkippedWorktree[]
  skippedFilesTotal: number
  storedAcknowledgedCount?: number
  findings: Finding[]
  counts: ScanCounts
  focusedWorkspaceId: string | null
}

declare module 'orca' {
  interface PluginRequests {
    /** Read the latest cached scan snapshot and worker scan state. */
    'guard.getState': {
      output: {
        snapshot: ScanSnapshot | null
        scanning: boolean
        lastError: string | null
      }
    }
    /** Trigger an immediate local worktree scan (all worktrees, or one scoped workspaceId). */
    'guard.scan': {
      input?: { workspaceId?: string; reason?: string }
      output: { snapshot: ScanSnapshot }
    }
    /** Mark a finding as acknowledged (reviewed) or restore it to active. */
    'guard.acknowledge': {
      input: { findingId: string; acknowledged: boolean }
      output: { snapshot: ScanSnapshot }
    }
    /** Clear all stored acknowledgement IDs so previously reviewed findings become active again. */
    'guard.resetAcknowledgements': {
      output: { snapshot: ScanSnapshot | null; clearedCount: number }
    }
    /** Switch to the finding's worktree and open the referenced file in Orca's editor. */
    'guard.openFile': {
      input: { workspaceId: string; filePath: string }
      output: { opened: boolean }
    }
    /** Build a redacted Markdown audit report from the latest snapshot. */
    'guard.exportReport': {
      input?: { workspaceId?: string; scope?: string }
      output: { markdown: string; suggestedName: string }
    }
  }

  interface PluginPanelEvents {
    /** Broadcast whenever a scan finishes, focus changes, or acknowledgement state changes. */
    'guard.updated': { snapshot: ScanSnapshot; scanning: boolean }
    /** Broadcast when a scan begins, finishes, or encounters an error. */
    'guard.scanning': { scanning: boolean; error?: string | null }
  }
}
