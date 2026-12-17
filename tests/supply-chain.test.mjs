import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { scanSupplyChain } from '../worker/scanner/supply-chain.mjs'

const ctx = {
  workspaceId: 'ws-2',
  workspaceName: 'upgrade-deps',
  branch: 'chore/deps'
}

function makeDiff(files) {
  return {
    isGitRepo: true,
    files,
    totalFiles: files.length,
    totalAddedLines: files.reduce((n, f) => n + f.addedCount, 0),
    totalRemovedLines: files.reduce((n, f) => n + f.removedCount, 0),
    totalChangedLines: files.reduce((n, f) => n + f.addedCount + f.removedCount, 0)
  }
}

describe('supply-chain scanner (SUP-001 .. SUP-004)', () => {
  it('SUP-001 flags package.json lifecycle scripts as critical', () => {
    const diff = makeDiff([
      {
        filePath: 'packages/cli/package.json',
        status: 'modified',
        addedLines: [
          { line: 8, content: '    "postinstall": "node scripts/bootstrap.js",', source: 'unstaged' },
          { line: 9, content: '    "test": "node --test"', source: 'unstaged' }
        ],
        removedLines: [],
        addedCount: 2,
        removedCount: 0
      }
    ])

    const findings = scanSupplyChain(diff, ctx)
    assert.equal(findings.length, 1)
    assert.equal(findings[0].ruleId, 'SUP-001')
    assert.equal(findings[0].severity, 'critical')
    assert.equal(findings[0].line, 8)
  })

  it('SUP-002 flags CI/CD, Docker, Makefile, and husky changes as warning', () => {
    const diff = makeDiff([
      { filePath: '.github/workflows/release.yml', status: 'modified', addedLines: [], removedLines: [], addedCount: 5, removedCount: 1 },
      { filePath: 'Dockerfile.prod', status: 'added', addedLines: [], removedLines: [], addedCount: 20, removedCount: 0 },
      { filePath: '.husky/pre-commit', status: 'modified', addedLines: [], removedLines: [], addedCount: 2, removedCount: 0 },
      { filePath: 'src/utils/format.ts', status: 'modified', addedLines: [], removedLines: [], addedCount: 3, removedCount: 1 }
    ])

    const findings = scanSupplyChain(diff, ctx)
    assert.equal(findings.length, 3)
    assert.ok(findings.every((f) => f.ruleId === 'SUP-002' && f.severity === 'warning'))
  })

  it('SUP-003 flags auth/security paths, respects toggle, and avoids false positives on author/docs', () => {
    const diff = makeDiff([
      { filePath: 'src/auth/jwt-verifier.ts', status: 'modified', addedLines: [], removedLines: [], addedCount: 10, removedCount: 2 },
      { filePath: 'src/middleware/rbac.ts', status: 'modified', addedLines: [], removedLines: [], addedCount: 4, removedCount: 1 },
      // False-positive negatives:
      { filePath: 'src/models/author.ts', status: 'modified', addedLines: [], removedLines: [], addedCount: 3, removedCount: 0 },
      { filePath: 'docs/auth-architecture.md', status: 'modified', addedLines: [], removedLines: [], addedCount: 12, removedCount: 0 },
      { filePath: 'src/test/java/com/acme/auth/AuthServiceTest.java', status: 'modified', addedLines: [], removedLines: [], addedCount: 20, removedCount: 0 }
    ])

    const enabled = scanSupplyChain(diff, ctx, { enableSensitivePathRule: true })
    assert.equal(enabled.length, 2)
    assert.deepEqual(
      enabled.map((f) => f.filePath),
      ['src/auth/jwt-verifier.ts', 'src/middleware/rbac.ts']
    )

    const disabled = scanSupplyChain(diff, ctx, { enableSensitivePathRule: false })
    assert.equal(disabled.length, 0)
  })

  it('SUP-004 flags deleted lockfiles and large lockfile churn, ignoring small updates', () => {
    const diff = makeDiff([
      { filePath: 'pnpm-lock.yaml', status: 'deleted', addedLines: [], removedLines: [], addedCount: 0, removedCount: 400 },
      { filePath: 'package-lock.json', status: 'modified', addedLines: [], removedLines: [], addedCount: 1200, removedCount: 100 },
      { filePath: 'apps/web/yarn.lock', status: 'modified', addedLines: [], removedLines: [], addedCount: 420, removedCount: 10 },
      // Small lockfile update should not trigger
      { filePath: 'apps/docs/package-lock.json', status: 'modified', addedLines: [], removedLines: [], addedCount: 25, removedCount: 12 }
    ])

    const findings = scanSupplyChain(diff, ctx)
    assert.equal(findings.length, 3)
    const byFile = Object.fromEntries(findings.map((f) => [f.filePath, f]))
    assert.equal(byFile['pnpm-lock.yaml'].severity, 'warning')
    assert.equal(byFile['package-lock.json'].severity, 'warning')
    assert.equal(byFile['apps/web/yarn.lock'].severity, 'info')
  })
})
