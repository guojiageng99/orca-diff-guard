// Panel interaction & scope/coverage regression tests executed by `orca plugin test .`
import { assert, mockHost, mount, test } from 'orca/testing'
import * as panel from './panel'
import type { ScanSnapshot } from './protocol'

function makeSnapshot(overrides: Partial<ScanSnapshot> = {}): ScanSnapshot {
  return {
    status: 'complete',
    scannedAt: Date.UTC(2026, 11, 17, 3, 15, 0),
    discoveryTruncated: false,
    focusedWorkspaceId: 'ws-1',
    worktrees: [
      {
        id: 'ws-1',
        name: 'app / feat-auth',
        branch: 'feat/auth',
        path: '/repo/feat-auth',
        totalFiles: 3,
        totalAddedLines: 40,
        totalRemovedLines: 5,
        criticalCount: 1,
        warningCount: 1,
        infoCount: 0,
        acknowledgedCount: 0,
        skippedFilesCount: 0,
        partialSkippedFilesCount: 0,
        skippedFileReasons: {}
      }
    ],
    skippedWorktrees: [
      {
        id: 'ws-ssh',
        name: 'infra / prod-ssh',
        branch: 'main',
        hostId: 'ssh:prod',
        reason: 'Remote workspace'
      }
    ],
    failedWorktrees: [],
    skippedFilesTotal: 0,
    findings: [
      {
        id: 'SEC-001:111',
        ruleId: 'SEC-001',
        severity: 'critical',
        category: 'secret',
        title: 'Hardcoded OpenAI API Key detected',
        detail: 'Remove secret immediately.',
        workspaceId: 'ws-1',
        workspaceName: 'app / feat-auth',
        branch: 'feat/auth',
        filePath: 'src/ai.ts',
        line: 10,
        snippet: 'const key = "sk-p***REDACTED***9999"',
        acknowledged: false
      },
      {
        id: 'SUP-002:222',
        ruleId: 'SUP-002',
        severity: 'warning',
        category: 'supply-chain',
        title: 'CI/CD or infrastructure configuration modified',
        detail: 'Check workflow permissions.',
        workspaceId: 'ws-1',
        workspaceName: 'app / feat-auth',
        branch: 'feat/auth',
        filePath: '.github/workflows/ci.yml',
        snippet: 'MODIFIED .github/workflows/ci.yml (+4 / -1)',
        acknowledged: false
      }
    ],
    counts: {
      critical: 1,
      warning: 1,
      info: 0,
      acknowledged: 0,
      totalActive: 2
    },
    ...overrides
  }
}

test('renders findings, opens files, acknowledges findings, and exports Markdown report', async () => {
  let snapshot = makeSnapshot()
  const opened: { workspaceId: string; filePath: string }[] = []

  const host = mockHost({
    results: {
      'files.saveAs': () => ({ status: 'saved' })
    },
    requests: {
      'guard.getState': () => ({ snapshot, scanning: false, lastError: null }),
      'guard.scan': () => ({ snapshot }),
      'guard.openFile': (input) => {
        opened.push(input)
        return { opened: true }
      },
      'guard.acknowledge': ({ findingId, acknowledged }) => {
        snapshot = {
          ...snapshot,
          findings: snapshot.findings.map((f) =>
            f.id === findingId ? { ...f, acknowledged } : f
          )
        }
        const active = snapshot.findings.filter((f) => !f.acknowledged)
        snapshot.counts = {
          critical: active.filter((f) => f.severity === 'critical').length,
          warning: active.filter((f) => f.severity === 'warning').length,
          info: active.filter((f) => f.severity === 'info').length,
          acknowledged: snapshot.findings.length - active.length,
          totalActive: active.length
        }
        return { snapshot }
      }
    }
  })

  const view = await mount(panel, { host })
  assert.ok(view.find({ text: /Hardcoded OpenAI API Key detected/ }))
  assert.ok(view.find({ text: /1 Critical/ }))

  const openBtns = view.findAll({ type: 'Button', text: 'Open File' })
  assert.equal(openBtns.length, 2)
  await view.press(openBtns[0])
  assert.deepEqual(opened, [{ workspaceId: 'ws-1', filePath: 'src/ai.ts' }])

  const ackBtns = view.findAll({ type: 'Button', text: 'Acknowledge' })
  await view.press(ackBtns[0])
  assert.ok(view.find({ text: /1 Warning/ }))

  await view.select({ type: 'Tabs' }, 'acknowledged')
  assert.ok(view.find({ text: /Hardcoded OpenAI API Key detected/ }))
  assert.ok(view.find({ type: 'Button', text: 'Restore' }))

  await view.press({ label: 'Export Markdown report' })
  const saveCalls = host.callsOf('files.saveAs') as Array<{ data: string; mimeType: string }>
  assert.equal(saveCalls.length, 1)
  assert.equal(saveCalls[0].mimeType, 'text/markdown')
  assert.match(saveCalls[0].data, /# Diff Guard Security Audit Report/)
  assert.match(saveCalls[0].data, /Recognized credentials are masked automatically/)

  assert.deepEqual(view.errors, [])
  assert.deepEqual(view.warnings, [])
  assert.deepEqual(view.refusals, [])
  await view.unmount()
})

test('P1-07 & P2-08: removed scope falls back identically in export, info badge is separate, and export disables while scanning', async () => {
  const snapshot = makeSnapshot({
    findings: [
      {
        id: 'SUP-004:info1',
        ruleId: 'SUP-004',
        severity: 'info',
        category: 'supply-chain',
        title: 'Large dependency lockfile churn',
        detail: 'Lockfile changed.',
        workspaceId: 'ws-1',
        workspaceName: 'app / feat-auth',
        branch: 'feat/auth',
        filePath: 'pnpm-lock.yaml',
        snippet: 'LOCKFILE pnpm-lock.yaml (+350 / -10)',
        acknowledged: false
      }
    ],
    counts: { critical: 0, warning: 0, info: 1, acknowledged: 0, totalActive: 1 }
  })

  const host = mockHost({
    results: {
      'files.saveAs': () => ({ status: 'saved' })
    },
    requests: {
      'guard.getState': () => ({ snapshot, scanning: false, lastError: null })
    }
  })

  // Persisted scope points to a workspace ID that no longer exists
  const view = await mount(panel, {
    host,
    persisted: { plugin: { 'diff-guard.scope': 'ws-deleted-old' } }
  })

  // Info finding must display as "1 Info", NOT "1 Warning"
  assert.ok(view.find({ text: '1 Info' }))
  assert.equal(view.find({ text: /1 Warning/ }), null)

  // Export uses the same fallback scope ("All Worktrees") and includes ws-1's finding
  await view.press({ label: 'Export Markdown report' })
  const saveCalls = host.callsOf('files.saveAs') as Array<{ data: string }>
  assert.equal(saveCalls.length, 1)
  assert.match(saveCalls[0].data, /Worktrees Scanned\*\*: 1/)
  assert.match(saveCalls[0].data, /SUP-004/)

  // Scoped export to ws-1 must NOT leak unrelated skippedWorktrees ("prod-ssh")
  await view.select({ type: 'Select' }, 'ws-1')
  await view.press({ label: 'Export Markdown report' })
  const scopedCalls = host.callsOf('files.saveAs') as Array<{ data: string }>
  assert.equal(scopedCalls[1].data.includes('prod-ssh'), false)

  // While scanning event is active, Export button is disabled
  await view.post('guard.scanning', { scanning: true, error: null })
  const exportBtn = view.find({ label: 'Export Markdown report' })
  assert.equal(exportBtn?.disabled, true)

  assert.deepEqual(view.errors, [])
  assert.deepEqual(view.warnings, [])
  assert.deepEqual(view.refusals, [])
  await view.unmount()
})

test('Pre-release A1/A2/A5/A6: search & category filter, coverage details, scoped rescan, and confirmed ack reset', async () => {
  let snapshot = makeSnapshot({
    status: 'partial',
    skippedFilesTotal: 2,
    storedAcknowledgedCount: 1,
    worktrees: [
      {
        id: 'ws-1',
        name: 'app / feat-auth',
        branch: 'feat/auth',
        path: '/repo/feat-auth',
        scannedAt: Date.UTC(2026, 11, 17, 3, 15, 0),
        totalFiles: 5,
        totalAddedLines: 40,
        totalRemovedLines: 5,
        criticalCount: 1,
        warningCount: 1,
        infoCount: 0,
        acknowledgedCount: 0,
        skippedFilesCount: 3,
        partialSkippedFilesCount: 2,
        skippedFileReasons: { 'too-large': 2, binary: 1 },
        skippedFileSamples: { 'too-large': ['data/huge.json'] }
      }
    ]
  })
  const scanInputs: unknown[] = []
  let resetCalls = 0

  const host = mockHost({
    requests: {
      'guard.getState': () => ({ snapshot, scanning: false, lastError: null }),
      'guard.scan': (input) => {
        scanInputs.push(input)
        return { snapshot }
      },
      'guard.resetAcknowledgements': () => {
        resetCalls += 1
        snapshot = { ...snapshot, storedAcknowledgedCount: 0 }
        return { snapshot, clearedCount: 1 }
      }
    }
  })

  const view = await mount(panel, { host })

  // A1: Coverage details collapsible shows worktree skip breakdown & sample
  await view.toggle({ type: 'Collapsible', text: /Coverage details/ })
  assert.ok(view.find({ text: /data\/huge\.json/ }))

  // A2: Local search + category filter + no-match state + clear filters
  await view.type({ label: 'Search findings' }, 'ci.yml')
  assert.ok(view.find({ text: /Showing 1 of 2/ }))
  assert.ok(view.find({ text: /CI\/CD or infrastructure configuration modified/ }))
  assert.equal(view.find({ text: /Hardcoded OpenAI API Key detected/ }), null)

  await view.select({ label: 'Filter by category' }, 'injection')
  assert.ok(view.find({ text: /No matching findings/ }))
  await view.press({ type: 'Button', text: 'Clear filters' })
  assert.ok(view.find({ text: /Hardcoded OpenAI API Key detected/ }))

  // A5: Scoped rescan passes workspaceId when scoped to ws-1
  await view.select({ label: 'Worktree scope' }, 'ws-1')
  await view.press({ label: 'Rescan worktrees' })
  assert.deepEqual(scanInputs, [{ reason: 'panel-rescan-scoped', workspaceId: 'ws-1' }])

  // A6: Two-step Reset acknowledgements confirmation in Ack tab
  await view.select({ type: 'Tabs' }, 'acknowledged')
  await view.press({ type: 'Button', text: 'Reset acknowledgements' })
  assert.equal(resetCalls, 0, 'Must require explicit confirmation before resetting')
  await view.press({ type: 'Button', text: 'Confirm Reset' })
  assert.equal(resetCalls, 1)

  assert.deepEqual(view.errors, [])
  assert.deepEqual(view.warnings, [])
  assert.deepEqual(view.refusals, [])
  await view.unmount()
})

test('Final polish P2: binary-only workspace renders Coverage details while keeping Clear status', async () => {
  const snapshot = makeSnapshot({
    status: 'complete',
    skippedFilesTotal: 0,
    findings: [],
    counts: { critical: 0, warning: 0, info: 0, acknowledged: 0, totalActive: 0 },
    worktrees: [
      {
        id: 'ws-1',
        name: 'app / assets',
        branch: 'main',
        path: '/repo/assets',
        scannedAt: Date.UTC(2026, 11, 17, 4, 0, 0),
        totalFiles: 3,
        totalAddedLines: 0,
        totalRemovedLines: 0,
        criticalCount: 0,
        warningCount: 0,
        infoCount: 0,
        acknowledgedCount: 0,
        skippedFilesCount: 3,
        partialSkippedFilesCount: 0,
        skippedFileReasons: { binary: 3 },
        skippedFileSamples: {}
      }
    ]
  })

  const host = mockHost({
    requests: {
      'guard.getState': () => ({ snapshot, scanning: false, lastError: null })
    }
  })

  const view = await mount(panel, { host })
  assert.ok(view.find({ text: 'Clear' }))
  assert.equal(view.find({ text: /Partial scan coverage/ }), null)
  await view.toggle({ type: 'Collapsible', text: /Coverage details/ })
  assert.ok(view.find({ text: /3 binary file\(s\) excluded/ }))
  assert.deepEqual(view.errors, [])
  assert.deepEqual(view.warnings, [])
  assert.deepEqual(view.refusals, [])
  await view.unmount()
})
