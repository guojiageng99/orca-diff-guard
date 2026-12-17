import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { scanBlastRadius } from '../worker/scanner/blast-radius.mjs'

const ctx = {
  workspaceId: 'ws-4',
  workspaceName: 'big-rewrite',
  branch: 'feat/rewrite'
}

describe('blast-radius scanner (BLR-001 .. BLR-003)', () => {
  it('stays clean when changes are within thresholds', () => {
    const diff = {
      isGitRepo: true,
      files: [
        { filePath: 'src/a.ts', status: 'modified', addedCount: 20, removedCount: 5 },
        { filePath: 'tests/a.test.ts', status: 'deleted', addedCount: 0, removedCount: 40 }
      ],
      totalFiles: 2,
      totalAddedLines: 20,
      totalRemovedLines: 45,
      totalChangedLines: 65
    }

    const findings = scanBlastRadius(diff, ctx)
    assert.equal(findings.length, 0)
  })

  it('BLR-001 and BLR-002 trigger when file or line counts exceed thresholds', () => {
    const files = Array.from({ length: 35 }, (_, i) => ({
      filePath: `src/mod-${i}.ts`,
      status: 'modified',
      addedCount: 40,
      removedCount: 10
    }))

    const diff = {
      isGitRepo: true,
      files,
      totalFiles: 35,
      totalAddedLines: 1400,
      totalRemovedLines: 350,
      totalChangedLines: 1750
    }

    const findings = scanBlastRadius(diff, ctx)
    assert.deepEqual(
      findings.map((f) => f.ruleId),
      ['BLR-001', 'BLR-002']
    )

    // Custom higher thresholds should suppress both
    const relaxed = scanBlastRadius(diff, ctx, {
      maxFilesThreshold: 50,
      maxLinesThreshold: 2000
    })
    assert.equal(relaxed.length, 0)
  })

  it('BLR-003 flags bulk deletion of >= 3 test files', () => {
    const diff = {
      isGitRepo: true,
      files: [
        { filePath: 'src/auth.test.ts', status: 'deleted', addedCount: 0, removedCount: 80 },
        { filePath: 'src/billing.spec.ts', status: 'deleted', addedCount: 0, removedCount: 60 },
        { filePath: 'tests/e2e/login.mjs', status: 'deleted', addedCount: 0, removedCount: 90 },
        { filePath: 'src/app.ts', status: 'modified', addedCount: 5, removedCount: 2 }
      ],
      totalFiles: 4,
      totalAddedLines: 5,
      totalRemovedLines: 232,
      totalChangedLines: 237
    }

    const findings = scanBlastRadius(diff, ctx)
    assert.equal(findings.length, 1)
    assert.equal(findings[0].ruleId, 'BLR-003')
    assert.equal(findings[0].severity, 'warning')
    assert.match(findings[0].snippet, /src\/auth\.test\.ts/)
  })
})
