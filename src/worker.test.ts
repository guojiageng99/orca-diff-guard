// Worker lifecycle, concurrency, failure-handling & Host API integration tests (`orca plugin test .`)
import { execFile } from 'node:child_process'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { assert, mockHost, mountWorker, test } from 'orca/testing'
import * as main from '../worker/main.mjs'

const execFileAsync = promisify(execFile)

async function createDirtyTempRepo(files: Record<string, string>) {
  const dir = await mkdtemp(join(tmpdir(), 'diff-guard-worker-test-'))
  await execFileAsync('git', ['init'], { cwd: dir, windowsHide: true })
  await execFileAsync('git', ['config', 'user.email', 'qa@example.com'], { cwd: dir, windowsHide: true })
  await execFileAsync('git', ['config', 'user.name', 'Diff Guard QA'], { cwd: dir, windowsHide: true })
  await writeFile(join(dir, 'README.md'), 'init\n', 'utf8')
  await execFileAsync('git', ['add', '.'], { cwd: dir, windowsHide: true })
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir, windowsHide: true })
  for (const [name, content] of Object.entries(files)) {
    await writeFile(join(dir, name), content, 'utf8')
  }
  return dir
}

test('worker serializes concurrent acknowledgements, updates status bar, validates openFile, and syncs focus', async () => {
  const key = ['AKIA', 'Z7X9Q2M4N8P3R6T5'].join('')
  const pem = ['-----BEGIN ', 'RSA PRIVATE KEY-----'].join('')
  const dir = await createDirtyTempRepo({
    'aws.ts': `export const k = "${key}"\n`,
    'key.txt': `${pem}\n`
  })

  try {
    const host = mockHost({
      results: {
        'project.list': { projects: [], truncated: false },
        'workspace.list': {
          workspaces: [
            { id: 'ws-1', kind: 'worktree', name: 'demo-wt', project: 'app', path: dir, branch: 'feat/demo', hostId: 'local' }
          ],
          truncated: false
        },
        'workspace.readContext': { workspaceId: 'ws-1', branch: 'feat/demo', displayName: 'demo-wt', terminals: [] },
        'workspace.open': { opened: true },
        'editor.open': { opened: true },
        'statusBar.update': { ok: true },
        'notifications.show': { delivered: true }
      }
    })

    const worker = await mountWorker(main, { host })
    const initial = (await worker.request('guard.getState')) as {
      snapshot: {
        counts: { critical: number; acknowledged: number }
        findings: Array<{ id: string; filePath: string }>
      }
    }
    assert.equal(initial.snapshot.counts.critical, 2)
    const [f1, f2] = initial.snapshot.findings

    // P1-05: Two concurrent acknowledgements must BOTH persist cleanly
    await Promise.all([
      worker.request('guard.acknowledge', { findingId: f1.id, acknowledged: true }),
      worker.request('guard.acknowledge', { findingId: f2.id, acknowledged: true })
    ])

    const state = (await worker.request('guard.getState')) as {
      snapshot: { counts: { critical: number; acknowledged: number } }
    }
    assert.equal(state.snapshot.counts.critical, 0)
    assert.equal(state.snapshot.counts.acknowledged, 2)
    assert.equal((host.data().storage.acknowledgedIds as string[]).length, 2)

    const statusCalls = host.callsOf('statusBar.update') as Array<{ text: string; tone: string }>
    const latestBar = statusCalls[statusCalls.length - 1]
    assert.equal(latestBar.tone, 'success')
    assert.equal(latestBar.text, 'Guard: Clean')

    // Valid openFile succeeds
    await worker.request('guard.openFile', { workspaceId: 'ws-1', filePath: f1.filePath })
    assert.deepEqual(host.callsOf('workspace.open'), [{ workspaceId: 'ws-1' }])
    assert.deepEqual(host.callsOf('editor.open'), [{ workspaceId: 'ws-1', path: f1.filePath }])

    // Security: path traversal or unknown workspaceId is rejected
    await assert.rejects(
      worker.request('guard.openFile', { workspaceId: 'ws-1', filePath: '../secret.txt' })
    )
    await assert.rejects(
      worker.request('guard.openFile', { workspaceId: 'ws-unknown', filePath: f1.filePath })
    )

    // P2-02: workspace.changed updates focusedWorkspaceId live without full rescan
    await worker.emit('workspace.changed', {
      context: { workspaceId: 'ws-2', branch: 'main', displayName: 'other', terminals: [] }
    })
    const afterFocus = (await worker.request('guard.getState')) as {
      snapshot: { focusedWorkspaceId: string | null }
    }
    assert.equal(afterFocus.snapshot.focusedWorkspaceId, 'ws-2')

    assert.deepEqual(worker.refusals, [])
    await worker.deactivate()
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('P0-02: workspace.list failure preserves previous snapshot, sets Guard: Error, and blocks passing report', async () => {
  const key = ['AKIA', 'Q2W3E4R5T6Y7U8I9'].join('')
  const dir = await createDirtyTempRepo({ 'aws.ts': `export const k = "${key}"\n` })

  try {
    let shouldFail = false
    const host = mockHost({
      results: {
        'project.list': { projects: [], truncated: false },
        'workspace.list': () => {
          if (shouldFail) throw new Error('host RPC offline')
          return {
            workspaces: [
              { id: 'ws-1', kind: 'worktree', name: 'demo-wt', project: 'app', path: dir, branch: 'main', hostId: 'local' }
            ],
            truncated: false
          }
        },
        'workspace.readContext': null,
        'statusBar.update': { ok: true },
        'notifications.show': { delivered: true }
      }
    })

    const worker = await mountWorker(main, { host })
    shouldFail = true

    await assert.rejects(worker.request('guard.scan', { reason: 'manual' }))

    const state = (await worker.request('guard.getState')) as {
      snapshot: { status: string; counts: { critical: number } }
      lastError: string | null
    }
    assert.equal(state.snapshot.counts.critical, 1, 'Previous findings must not be wiped on discovery failure')
    assert.equal(state.snapshot.status, 'failed')
    assert.match(state.lastError || '', /Workspace discovery failed/)

    const statusCalls = host.callsOf('statusBar.update') as Array<{ text: string; tone: string }>
    const latestBar = statusCalls[statusCalls.length - 1]
    assert.equal(latestBar.text, 'Guard: Error')
    assert.equal(latestBar.tone, 'danger')

    const exported = (await worker.request('guard.exportReport')) as { markdown: string }
    assert.match(exported.markdown, /\*\*Scan Status\*\*: failed/)
    assert.equal(exported.markdown.includes('passed Diff Guard'), false)

    await worker.deactivate()
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('Round-3 P1: empty discovery NEVER resurrects a cached clean snapshot', async () => {
  const cachedClean = {
    status: 'complete',
    scannedAt: Date.UTC(2026, 11, 17, 3, 20, 0),
    discoveryTruncated: false,
    focusedWorkspaceId: 'ws-old',
    worktrees: [
      {
        id: 'ws-old',
        name: 'app / old-wt',
        branch: 'main',
        path: '/old/path',
        totalFiles: 0,
        totalAddedLines: 0,
        totalRemovedLines: 0,
        criticalCount: 0,
        warningCount: 0,
        infoCount: 0,
        acknowledgedCount: 0
      }
    ],
    skippedWorktrees: [],
    failedWorktrees: [],
    skippedFilesTotal: 0,
    findings: [],
    counts: { critical: 0, warning: 0, info: 0, acknowledged: 0, totalActive: 0 }
  }

  const host = mockHost({
    storage: { latestSnapshot: cachedClean },
    results: {
      'project.list': { projects: [], truncated: false },
      'workspace.list': { workspaces: [], truncated: false },
      'workspace.readContext': null,
      'statusBar.update': { ok: true }
    }
  })

  const worker = await mountWorker(main, { host })
  const state = (await worker.request('guard.getState')) as {
    snapshot: { status: string; worktrees: unknown[] }
  }
  assert.equal(state.snapshot.status, 'no-worktrees')
  assert.equal(state.snapshot.worktrees.length, 0)

  const statusCalls = host.callsOf('statusBar.update') as Array<{ text: string }>
  assert.equal(statusCalls[statusCalls.length - 1].text, 'Guard: No Repos')

  const exported = (await worker.request('guard.exportReport')) as { markdown: string }
  assert.match(exported.markdown, /\*\*Scan Status\*\*: no-worktrees/)
  assert.equal(exported.markdown.includes('passed Diff Guard'), false)

  await worker.deactivate()
})

test('Round-3 P1 & P2-01: queued scoped scans return trailing batch snapshot, export waits, and focus change is not reverted', async () => {
  const dirA = await createDirtyTempRepo({})
  const dirB = await createDirtyTempRepo({})
  const dirC = await createDirtyTempRepo({})

  try {
    const workspaces = [
      { id: 'ws-a', kind: 'worktree', name: 'a', project: 'app', path: dirA, branch: 'a', hostId: 'local' },
      { id: 'ws-b', kind: 'worktree', name: 'b', project: 'app', path: dirB, branch: 'b', hostId: 'local' },
      { id: 'ws-c', kind: 'worktree', name: 'c', project: 'app', path: dirC, branch: 'c', hostId: 'local' }
    ]

    let callCount = 0
    let mockFocusedId = 'ws-a'
    let releaseScanA: (() => void) | null = null
    let releaseTrailing: (() => void) | null = null

    const host = mockHost({
      results: {
        'project.list': { projects: [], truncated: false },
        'workspace.list': () => {
          callCount += 1
          if (callCount === 1) return { workspaces, truncated: false }
          if (callCount === 2) {
            return new Promise((resolve) => {
              releaseScanA = () => resolve({ workspaces, truncated: false })
            })
          }
          if (callCount === 3) {
            return new Promise((resolve) => {
              releaseTrailing = () => resolve({ workspaces, truncated: false })
            })
          }
          return { workspaces, truncated: false }
        },
        'workspace.readContext': () => ({
          workspaceId: mockFocusedId,
          branch: mockFocusedId,
          displayName: mockFocusedId,
          terminals: []
        }),
        'statusBar.update': { ok: true },
        'notifications.show': { delivered: true }
      }
    })

    const worker = await mountWorker(main, { host })

    // Introduce fresh critical secrets into B and C after initial clean scan
    const keyB = ['AKIA', 'B1B2B3B4B5B6B7B8'].join('')
    const keyC = ['AKIA', 'C1C2C3C4C5C6C7C8'].join('')
    await writeFile(join(dirB, 'leak.ts'), `export const k = "${keyB}"\n`, 'utf8')
    await writeFile(join(dirC, 'leak.ts'), `export const k = "${keyC}"\n`, 'utf8')

    // Start scan A (pauses on workspace.list #2), switch focus -> ws-b, queue B & C, AND request scoped export for B
    const pA = worker.request('guard.scan', { workspaceId: 'ws-a', reason: 'scan-a' }) as Promise<{
      snapshot: { focusedWorkspaceId: string | null; counts: { critical: number } }
    }>
    await new Promise((r) => setTimeout(r, 15))
    mockFocusedId = 'ws-b'
    const pFocus = worker.emit('workspace.changed', {
      context: { workspaceId: 'ws-b', branch: 'b', displayName: 'b', terminals: [] }
    })
    const pB = worker.request('guard.scan', { workspaceId: 'ws-b', reason: 'scan-b' }) as Promise<{
      snapshot: { counts: { critical: number }; findings: Array<{ workspaceId: string }> }
    }>
    const pC = worker.request('guard.scan', { workspaceId: 'ws-c', reason: 'scan-c' }) as Promise<{
      snapshot: { counts: { critical: number }; findings: Array<{ workspaceId: string }> }
    }>
    const pExportB = worker.request('guard.exportReport', { scope: 'ws-b' }) as Promise<{
      markdown: string
    }>

    await new Promise((r) => setTimeout(r, 15))
    releaseScanA!()

    // A resolves first with 0 criticals, preserving focus=ws-b; trailing scan for B+C pauses on releaseTrailing
    const [resA] = await Promise.all([pA, pFocus])
    assert.equal(resA.snapshot.focusedWorkspaceId, 'ws-b', 'Paused scan A must not revert mid-scan focus change')
    assert.equal(resA.snapshot.counts.critical, 0)

    await new Promise((r) => setTimeout(r, 25))
    assert.ok(releaseTrailing, 'Trailing batch for B and C must have started')
    releaseTrailing!()

    const [resB, resC, exportB] = await Promise.all([pB, pC, pExportB])
    // Both queued RPCs MUST receive the trailing batch snapshot containing BOTH B and C criticals
    assert.equal(resB.snapshot.counts.critical, 2)
    assert.equal(resC.snapshot.counts.critical, 2)
    assert.ok(resB.snapshot.findings.some((f) => f.workspaceId === 'ws-b'))
    assert.ok(resC.snapshot.findings.some((f) => f.workspaceId === 'ws-c'))

    // Export for B waited for trailing scan and MUST report B's critical finding (not a stale passing report)
    assert.match(exportB.markdown, /SEC-001/)
    assert.equal(exportB.markdown.includes('passed Diff Guard'), false)

    await worker.deactivate()
  } finally {
    await rm(dirA, { recursive: true, force: true })
    await rm(dirB, { recursive: true, force: true })
    await rm(dirC, { recursive: true, force: true })
  }
})

test('P1-05: storage write rejection surfaces error on guard.acknowledge', async () => {
  const key = ['AKIA', 'D1D2D3D4D5D6D7D8'].join('')
  const dir = await createDirtyTempRepo({ 'aws.ts': `export const k = "${key}"\n` })

  try {
    let failWrites = false
    const host = mockHost({
      results: {
        'project.list': { projects: [], truncated: false },
        'workspace.list': {
          workspaces: [
            { id: 'ws-1', kind: 'worktree', name: 'demo-wt', path: dir, branch: 'main', hostId: 'local' }
          ],
          truncated: false
        },
        'workspace.readContext': null,
        'statusBar.update': { ok: true },
        'notifications.show': { delivered: true },
        'storage.set': () => {
          if (failWrites) throw new Error('disk full')
          return { ok: true }
        }
      }
    })

    const worker = await mountWorker(main, { host })
    const initial = (await worker.request('guard.getState')) as {
      snapshot: { findings: Array<{ id: string }> }
    }
    failWrites = true

    await assert.rejects(
      worker.request('guard.acknowledge', { findingId: initial.snapshot.findings[0].id, acknowledged: true })
    )
    await worker.deactivate()
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('Pre-release A5 & A6: excludes hidden projects, includes coverage in status tooltip, and resets acknowledgements', async () => {
  const key = ['AKIA', 'E1E2E3E4E5E6E7E8'].join('')
  const visibleDir = await createDirtyTempRepo({
    'aws.ts': `export const k = "${key}"\n`,
    'huge.log': 'x'.repeat(300_000)
  })
  const hiddenDir = await createDirtyTempRepo({
    'hidden.ts': `export const k = "${key}"\n`
  })

  try {
    const host = mockHost({
      results: {
        'project.list': {
          projects: [
            { id: 'proj-visible', name: 'visible-app', kind: 'git', hostId: 'local', path: visibleDir, hidden: false },
            { id: 'proj-hidden', name: 'secret-archive', kind: 'git', hostId: 'local', path: hiddenDir, hidden: true }
          ],
          truncated: false
        },
        'workspace.list': {
          workspaces: [
            { id: 'ws-vis', projectId: 'proj-visible', project: 'visible-app', kind: 'worktree', name: 'main', path: visibleDir, branch: 'main', hostId: 'local' },
            { id: 'ws-hid', projectId: 'proj-hidden', project: 'secret-archive', kind: 'worktree', name: 'main', path: hiddenDir, branch: 'main', hostId: 'local' }
          ],
          truncated: false
        },
        'workspace.readContext': null,
        'statusBar.update': { ok: true },
        'notifications.show': { delivered: true }
      }
    })

    const worker = await mountWorker(main, { host })
    const state = (await worker.request('guard.getState')) as {
      snapshot: {
        status: string
        worktrees: Array<{ id: string }>
        findings: Array<{ id: string }>
        storedAcknowledgedCount: number
      }
    }

    // Hidden project workspace must be excluded completely
    assert.deepEqual(state.snapshot.worktrees.map((w) => w.id), ['ws-vis'])
    assert.equal(state.snapshot.status, 'partial')

    // Status bar tooltip MUST mention partial coverage even when critical count is displayed
    const barCalls = host.callsOf('statusBar.update') as Array<{ text: string; tooltip: string }>
    const latestBar = barCalls[barCalls.length - 1]
    assert.equal(latestBar.text, 'Guard: 1 crit')
    assert.match(latestBar.tooltip, /Partial coverage/)

    // Acknowledge finding, verify stored count = 1, then reset acknowledgements cleanly
    const findingId = state.snapshot.findings[0].id
    const acked = (await worker.request('guard.acknowledge', { findingId, acknowledged: true })) as {
      snapshot: { counts: { critical: number }; storedAcknowledgedCount: number }
    }
    assert.equal(acked.snapshot.counts.critical, 0)
    assert.equal(acked.snapshot.storedAcknowledgedCount, 1)

    const resetRes = (await worker.request('guard.resetAcknowledgements')) as {
      snapshot: { counts: { critical: number }; storedAcknowledgedCount: number }
      clearedCount: number
    }
    assert.equal(resetRes.clearedCount, 1)
    assert.equal(resetRes.snapshot.counts.critical, 1)
    assert.equal(resetRes.snapshot.storedAcknowledgedCount, 0)
    assert.deepEqual(host.data().storage.acknowledgedIds, [])

    await worker.deactivate()
  } finally {
    await rm(visibleDir, { recursive: true, force: true })
    await rm(hiddenDir, { recursive: true, force: true })
  }
})

test('Final polish P1: hiding a project evicts cached findings on scoped rescan and project.list failure stays conservative', async () => {
  const key = ['AKIA', 'F1F2F3F4F5F6F7F8'].join('')
  const dirA = await createDirtyTempRepo({})
  const dirB = await createDirtyTempRepo({ 'leak.ts': `export const k = "${key}"\n` })

  try {
    let bHidden = false
    let projectListMode: 'ok' | 'fail' | 'truncated' = 'ok'

    const host = mockHost({
      results: {
        'project.list': () => {
          if (projectListMode === 'fail') throw new Error('project list unavailable')
          return {
            projects: [
              { id: 'p-a', name: 'app-a', kind: 'git', hostId: 'local', path: dirA, hidden: false },
              ...(projectListMode === 'truncated'
                ? []
                : [{ id: 'p-b', name: 'app-b', kind: 'git', hostId: 'local', path: dirB, hidden: bHidden }])
            ],
            truncated: projectListMode === 'truncated'
          }
        },
        'workspace.list': {
          workspaces: [
            { id: 'ws-a', projectId: 'p-a', project: 'app-a', kind: 'worktree', name: 'main', path: dirA, branch: 'main', hostId: 'local' },
            { id: 'ws-b', projectId: 'p-b', project: 'app-b', kind: 'worktree', name: 'main', path: dirB, branch: 'main', hostId: 'local' }
          ],
          truncated: false
        },
        'workspace.readContext': null,
        'statusBar.update': { ok: true },
        'notifications.show': { delivered: true }
      }
    })

    const worker = await mountWorker(main, { host })
    let state = (await worker.request('guard.getState')) as {
      snapshot: { status: string; worktrees: Array<{ id: string }>; findings: Array<{ workspaceId: string }> }
    }
    assert.equal(state.snapshot.worktrees.length, 2)
    assert.ok(state.snapshot.findings.some((f) => f.workspaceId === 'ws-b'))

    // Hide project B, then run a SCOPED rescan of A -> B MUST be evicted immediately
    bHidden = true
    const scopedRes = (await worker.request('guard.scan', { workspaceId: 'ws-a', reason: 'scoped-a' })) as {
      snapshot: { status: string; worktrees: Array<{ id: string }>; findings: Array<{ workspaceId: string }> }
    }
    assert.deepEqual(scopedRes.snapshot.worktrees.map((w) => w.id), ['ws-a'])
    assert.equal(scopedRes.snapshot.findings.some((f) => f.workspaceId === 'ws-b'), false)

    // Simulate project.list rejection -> B MUST stay excluded AND status MUST be partial (not complete)
    projectListMode = 'fail'
    const afterFail = (await worker.request('guard.scan', { reason: 'after-proj-fail' })) as {
      snapshot: { status: string; worktrees: Array<{ id: string }>; findings: Array<{ workspaceId: string }> }
    }
    assert.deepEqual(afterFail.snapshot.worktrees.map((w) => w.id), ['ws-a'])
    assert.equal(afterFail.snapshot.status, 'partial')

    // Simulate project.list truncation -> B MUST stay excluded AND status MUST be partial
    projectListMode = 'truncated'
    const afterTrunc = (await worker.request('guard.scan', { reason: 'after-proj-trunc' })) as {
      snapshot: { status: string; worktrees: Array<{ id: string }> }
    }
    assert.deepEqual(afterTrunc.snapshot.worktrees.map((w) => w.id), ['ws-a'])
    assert.equal(afterTrunc.snapshot.status, 'partial')

    await worker.deactivate()
  } finally {
    await rm(dirA, { recursive: true, force: true })
    await rm(dirB, { recursive: true, force: true })
  }
})
