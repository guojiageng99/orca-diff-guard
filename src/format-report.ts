import type { ScanSnapshot } from './protocol'
import { generateSharedMarkdownReport, resolveScope as resolveSharedScope } from './report-shared.mjs'

export interface ResolvedScope {
  effectiveScope: string
  targetWorkspaceId: string | null
  scopeLabel: string
  isFallback: boolean
}

export function resolveScope(snapshot: ScanSnapshot | null, rawScope: string): ResolvedScope {
  return resolveSharedScope(snapshot, rawScope) as ResolvedScope
}

export function formatMarkdownReport(snapshot: ScanSnapshot, rawScope?: string): string {
  return generateSharedMarkdownReport(snapshot, { scope: rawScope || 'all' })
}
