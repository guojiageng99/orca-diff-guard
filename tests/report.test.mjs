import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { generateMarkdownReport } from '../worker/scanner/report.mjs'

describe('markdown report generator', () => {
  it('renders clean summary when there are zero active findings', () => {
    const md = generateMarkdownReport({
      scannedAt: Date.UTC(2026, 11, 17, 3, 0, 0),
      worktrees: [
        {
          id: 'ws-1',
          name: 'app-main',
          branch: 'main',
          totalFiles: 2,
          totalAddedLines: 14,
          totalRemovedLines: 3,
          criticalCount: 0,
          warningCount: 0,
          infoCount: 0
        }
      ],
      skippedWorktrees: [],
      findings: []
    })

    assert.match(md, /# Diff Guard Security Audit Report/)
    assert.match(md, /0 Critical, 0 Warning, 0 Info/)
    assert.match(md, /passed Diff Guard checks with 0 active findings/)
  })

  it('groups active findings by severity and separates acknowledged findings', () => {
    const md = generateMarkdownReport({
      scannedAt: Date.UTC(2026, 11, 17, 3, 0, 0),
      worktrees: [
        {
          id: 'ws-1',
          name: 'feat-auth',
          branch: 'feat/auth',
          totalFiles: 5,
          totalAddedLines: 120,
          totalRemovedLines: 10,
          criticalCount: 1,
          warningCount: 1,
          infoCount: 0
        }
      ],
      skippedWorktrees: [
        { id: 'ws-2', name: 'remote-box', hostId: 'ssh:dev', reason: 'Remote workspace' }
      ],
      findings: [
        {
          id: 'SEC-001:abc',
          ruleId: 'SEC-001',
          severity: 'critical',
          category: 'secret',
          title: 'Hardcoded OpenAI API Key detected',
          detail: 'Rotate key immediately.',
          workspaceId: 'ws-1',
          workspaceName: 'feat-auth',
          branch: 'feat/auth',
          filePath: 'src/ai.ts',
          line: 12,
          snippet: 'const key = "sk-p***REDACTED***1234"',
          acknowledged: false
        },
        {
          id: 'SUP-003:def',
          ruleId: 'SUP-003',
          severity: 'warning',
          category: 'supply-chain',
          title: 'Security-sensitive file changed',
          detail: 'Review auth middleware.',
          workspaceId: 'ws-1',
          workspaceName: 'feat-auth',
          branch: 'feat/auth',
          filePath: 'src/middleware/auth.ts',
          acknowledged: true
        }
      ]
    })

    assert.match(md, /### CRITICAL \(1\)/)
    assert.match(md, /\*\*\[SEC-001\] Hardcoded OpenAI API Key detected\*\*/)
    assert.match(md, /src\/ai\.ts:12/)
    assert.match(md, /## Skipped Worktrees/)
    assert.match(md, /## Acknowledged Findings \(1\)/)
  })
})
