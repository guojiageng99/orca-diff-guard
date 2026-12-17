import { isAbsolute } from 'node:path'
import { computeScanStatus, scanFleet, scanWorktree, sortFindings } from './scanner/index.mjs'
import { sanitizeFinding } from './scanner/redaction.mjs'
import { generateMarkdownReport } from './scanner/report.mjs'
import { normalizePath } from './scanner/utils.mjs'

const STORAGE_ACK_KEY = 'acknowledgedIds'
const STORAGE_SNAPSHOT_KEY = 'latestSnapshot'
const STATUS_BAR_ID = 'risk-status'
const AGENT_DEBOUNCE_MS = 2000
const WORKSPACE_DEBOUNCE_MS = 1500
const SETTINGS_DEBOUNCE_MS = 500

const activeTimers = new Map()
const disposables = []

function clearAllTimers() {
  for (const timer of activeTimers.values()) {
    clearTimeout(timer)
  }
  activeTimers.clear()
}

function makeHostError(code, message) {
  const err = new Error(message)
  err.code = code
  return err
}

function normalizeSnapshotShape(snapshot) {
  if (!snapshot || typeof snapshot !== 'object') return null
  const worktrees = Array.isArray(snapshot.worktrees) ? snapshot.worktrees : []
  const skippedWorktrees = Array.isArray(snapshot.skippedWorktrees)
    ? snapshot.skippedWorktrees
    : []
  const failedWorktrees = Array.isArray(snapshot.failedWorktrees) ? snapshot.failedWorktrees : []
  const discoveryTruncated = Boolean(snapshot.discoveryTruncated)
  const skippedFilesTotal = worktrees.reduce(
    (sum, wt) => sum + (wt.partialSkippedFilesCount || 0),
    0
  )
  const status =
    snapshot.status ||
    computeScanStatus({ worktrees, failedWorktrees, discoveryTruncated })

  return {
    ...snapshot,
    status,
    discoveryTruncated,
    worktrees,
    skippedWorktrees,
    failedWorktrees,
    skippedFilesTotal,
    focusedWorkspaceId: snapshot.focusedWorkspaceId ?? null
  }
}

function recountSnapshot(rawSnapshot, acknowledgedSet) {
  const snapshot = normalizeSnapshotShape(rawSnapshot)
  if (!snapshot) return null

  const findings = sortFindings(
    (snapshot.findings || []).map((f) =>
      sanitizeFinding({
        ...f,
        acknowledged: acknowledgedSet.has(f.id)
      })
    )
  )

  const byWorkspace = new Map()
  for (const f of findings) {
    let bucket = byWorkspace.get(f.workspaceId)
    if (!bucket) {
      bucket = { critical: 0, warning: 0, info: 0, ack: 0 }
      byWorkspace.set(f.workspaceId, bucket)
    }
    if (f.acknowledged) {
      bucket.ack += 1
    } else if (f.severity === 'critical') {
      bucket.critical += 1
    } else if (f.severity === 'warning') {
      bucket.warning += 1
    } else {
      bucket.info += 1
    }
  }

  const worktrees = snapshot.worktrees.map((wt) => {
    const bucket = byWorkspace.get(wt.id) || { critical: 0, warning: 0, info: 0, ack: 0 }
    return {
      ...wt,
      criticalCount: bucket.critical,
      warningCount: bucket.warning,
      infoCount: bucket.info,
      acknowledgedCount: bucket.ack
    }
  })

  const active = findings.filter((f) => !f.acknowledged)
  const status =
    snapshot.status === 'failed'
      ? 'failed'
      : computeScanStatus({
          worktrees,
          failedWorktrees: snapshot.failedWorktrees,
          discoveryTruncated: snapshot.discoveryTruncated
        })

  return {
    ...snapshot,
    status,
    worktrees,
    findings,
    storedAcknowledgedCount: acknowledgedSet.size,
    counts: {
      critical: active.filter((f) => f.severity === 'critical').length,
      warning: active.filter((f) => f.severity === 'warning').length,
      info: active.filter((f) => f.severity === 'info').length,
      acknowledged: findings.length - active.length,
      totalActive: active.length
    }
  }
}

async function readSettings(orca) {
  try {
    const raw = await orca.settings.get()
    return raw && typeof raw === 'object' ? raw : {}
  } catch {
    return {}
  }
}

async function readAcknowledgedIds(orca) {
  try {
    const val = await orca.storage.get(STORAGE_ACK_KEY)
    if (Array.isArray(val)) {
      return new Set(val.filter((item) => typeof item === 'string'))
    }
  } catch {
    // ignore initial storage read error
  }
  return new Set()
}

async function writeAcknowledgedIdsStrict(orca, idSet) {
  await orca.storage.set(STORAGE_ACK_KEY, [...idSet])
}

async function readStoredSnapshot(orca) {
  try {
    const val = await orca.storage.get(STORAGE_SNAPSHOT_KEY)
    if (val && typeof val === 'object' && Array.isArray(val.findings)) {
      return normalizeSnapshotShape(val)
    }
  } catch {
    // ignore storage read error
  }
  return null
}

async function writeStoredSnapshot(orca, snapshot) {
  try {
    await orca.storage.set(STORAGE_SNAPSHOT_KEY, snapshot)
  } catch (err) {
    orca.log(
      `Failed to persist latestSnapshot: ${err instanceof Error ? err.message : String(err)}`
    )
  }
}

function buildCoverageTooltipSuffix(snapshot) {
  if (!snapshot) return ''
  const parts = []
  if (snapshot.discoveryTruncated) parts.push('discovery truncated')
  if ((snapshot.failedWorktrees?.length ?? 0) > 0) {
    parts.push(`${snapshot.failedWorktrees.length} worktree(s) failed`)
  }
  if ((snapshot.skippedFilesTotal ?? 0) > 0) {
    parts.push(`${snapshot.skippedFilesTotal} file(s) skipped`)
  }
  if (parts.length === 0 && snapshot.status !== 'partial') return ''
  return ` · Partial coverage (${parts.join(', ') || 'incomplete'})`
}

async function updateStatusBar(orca, snapshot, lastError = null) {
  if (!orca.host.has('statusBar.update')) return
  const counts = snapshot?.counts || { critical: 0, warning: 0, info: 0, totalActive: 0 }
  const wtCount = snapshot?.worktrees?.length ?? 0
  const coverageNote = buildCoverageTooltipSuffix(snapshot)

  let payload
  if (lastError) {
    payload = {
      id: STATUS_BAR_ID,
      text: 'Guard: Error',
      icon: 'error',
      tone: 'danger',
      tooltip: `Diff Guard scan failed: ${lastError}`
    }
  } else if (!snapshot) {
    payload = {
      id: STATUS_BAR_ID,
      text: 'Guard: Ready',
      icon: 'gauge',
      tone: 'neutral',
      tooltip: 'Diff Guard — Click to scan local worktrees'
    }
  } else if (counts.critical > 0) {
    payload = {
      id: STATUS_BAR_ID,
      text: `Guard: ${counts.critical} crit`,
      icon: 'error',
      tone: 'danger',
      tooltip: `Diff Guard: ${counts.critical} critical, ${counts.warning} warning across ${wtCount} worktree(s)${coverageNote}`
    }
  } else if (counts.warning > 0) {
    payload = {
      id: STATUS_BAR_ID,
      text: `Guard: ${counts.warning} warn`,
      icon: 'warning',
      tone: 'warning',
      tooltip: `Diff Guard: ${counts.warning} warning(s) across ${wtCount} worktree(s)${coverageNote}`
    }
  } else if (snapshot.status === 'partial' || snapshot.status === 'failed') {
    payload = {
      id: STATUS_BAR_ID,
      text: 'Guard: Partial',
      icon: 'warning',
      tone: 'warning',
      tooltip: `Diff Guard: Incomplete scan coverage across ${wtCount} worktree(s)${coverageNote}`
    }
  } else if (snapshot.status === 'no-worktrees') {
    payload = {
      id: STATUS_BAR_ID,
      text: 'Guard: No Repos',
      icon: 'info',
      tone: 'neutral',
      tooltip: 'Diff Guard: No local Git worktrees found'
    }
  } else if (counts.info > 0) {
    payload = {
      id: STATUS_BAR_ID,
      text: `Guard: ${counts.info} info`,
      icon: 'info',
      tone: 'accent',
      tooltip: `Diff Guard: ${counts.info} info notice(s) across ${wtCount} worktree(s)${coverageNote}`
    }
  } else {
    payload = {
      id: STATUS_BAR_ID,
      text: 'Guard: Clean',
      icon: 'check',
      tone: 'success',
      tooltip: `Diff Guard: Clean across ${wtCount} local worktree(s)`
    }
  }

  try {
    await orca.host.call('statusBar.update', payload)
  } catch {
    // Non-fatal in headless / mock environments
  }
}

export default async function activate(orca) {
  let acknowledgedIds = await readAcknowledgedIds(orca)
  let latestSnapshot = await readStoredSnapshot(orca)
  let currentFocusedWorkspaceId = latestSnapshot?.focusedWorkspaceId ?? null
  let focusVersion = 0
  const knownHiddenProjectIds = new Set()
  let scanning = false
  let lastError = null
  let inFlightScan = null
  let pendingFullScan = false
  let pendingScanReason = 'queued'
  const pendingScopedWorkspaceIds = new Set()
  let pendingBatchPromise = null
  let pendingBatchResolve = null
  let pendingBatchReject = null

  // Serialize all acknowledgement & snapshot commits so concurrent mutations never overwrite each other
  let mutationChain = Promise.resolve()
  function enqueueMutation(fn) {
    const run = mutationChain.then(fn, fn)
    mutationChain = run.catch(() => {})
    return run
  }

  let previousActiveCriticalIds = new Set(
    (latestSnapshot?.findings || [])
      .filter((f) => f.severity === 'critical' && !f.acknowledged)
      .map((f) => f.id)
  )

  async function maybeNotifyCritical(snapshot, settings) {
    const currentActiveCriticalIds = new Set(
      (snapshot.findings || [])
        .filter((f) => f.severity === 'critical' && !f.acknowledged)
        .map((f) => f.id)
    )

    const newlyAppeared = (snapshot.findings || []).filter(
      (f) =>
        f.severity === 'critical' &&
        !f.acknowledged &&
        !previousActiveCriticalIds.has(f.id)
    )

    // Update immediately to the current active set so resolved -> reappearing criticals notify again
    previousActiveCriticalIds = currentActiveCriticalIds

    if (settings.notifyOnCritical === false) return
    if (!orca.host.has('notifications.show')) return
    if (newlyAppeared.length === 0) return

    const first = newlyAppeared[0]
    const loc = typeof first.line === 'number' ? `${first.filePath}:${first.line}` : first.filePath
    const extra = newlyAppeared.length > 1 ? ` (+${newlyAppeared.length - 1} more)` : ''
    try {
      await orca.host.call('notifications.show', {
        title:
          newlyAppeared.length === 1
            ? `Diff Guard: Critical risk (${first.ruleId})`
            : `Diff Guard: ${newlyAppeared.length} critical risks detected`,
        body: `[${first.ruleId}] ${first.title} in ${first.workspaceName} (${loc})${extra}`
      })
    } catch {
      // Ignore notification delivery errors
    }
  }

  async function executeScanOnce(reason = 'manual', options = {}) {
    scanning = true
    lastError = null
    orca.panels.post('guard.scanning', { scanning: true, error: null })

    const startFocusVersion = focusVersion

    try {
      const settings = await readSettings(orca)
      const focusedCtx = await orca.host.call('workspace.readContext').catch(() => null)
      if (focusVersion === startFocusVersion && focusedCtx && 'workspaceId' in focusedCtx) {
        currentFocusedWorkspaceId = focusedCtx.workspaceId ?? null
      }

      let wsListRes
      try {
        wsListRes = await orca.host.call('workspace.list')
      } catch (err) {
        // NEVER mask a real workspace discovery failure with a cached clean verdict
        const msg = `Workspace discovery failed: ${err instanceof Error ? err.message : String(err)}`
        lastError = msg
        orca.log(`Scan (${reason}) failed: ${msg}`)
        await enqueueMutation(async () => {
          if (latestSnapshot) {
            latestSnapshot = {
              ...latestSnapshot,
              status: 'failed',
              scanError: msg,
              focusedWorkspaceId: currentFocusedWorkspaceId
            }
            orca.panels.post('guard.updated', { snapshot: latestSnapshot, scanning: false })
          }
          await updateStatusBar(orca, latestSnapshot, lastError)
          orca.panels.post('guard.scanning', { scanning: false, error: lastError })
        })
        throw err
      }

      // Exclude worktrees belonging to Orca projects the user has explicitly hidden.
      // Track known hidden IDs conservatively so project.list rejection/truncation never re-exposes hidden projects
      // or silently claims complete coverage.
      let projectVisibilityUncertain = false
      if (orca.host.has('project.list')) {
        try {
          const projRes = await orca.host.call('project.list')
          if (projRes && Array.isArray(projRes.projects)) {
            for (const p of projRes.projects) {
              if (!p || !p.id) continue
              if (p.hidden === true) {
                knownHiddenProjectIds.add(p.id)
              } else if (p.hidden === false) {
                knownHiddenProjectIds.delete(p.id)
              }
            }
            if (projRes.truncated) {
              projectVisibilityUncertain = true
            }
          }
        } catch {
          projectVisibilityUncertain = true
        }
      }

      const rawWorkspaces = Array.isArray(wsListRes?.workspaces) ? wsListRes.workspaces : []
      const workspaces =
        knownHiddenProjectIds.size > 0
          ? rawWorkspaces.filter((w) => !w.projectId || !knownHiddenProjectIds.has(w.projectId))
          : rawWorkspaces
      const discoveryTruncated = Boolean(wsListRes?.truncated) || projectVisibilityUncertain

      // Scoped single or multi-workspace scan when requested via `guard.scan({ workspaceId })` or queued scoped scans
      const targetIds = Array.isArray(options.workspaceIds)
        ? options.workspaceIds.filter(Boolean)
        : options.workspaceId
          ? [options.workspaceId]
          : []

      let rawSnapshot
      if (targetIds.length > 0 && latestSnapshot) {
        const visibleIdSet = new Set(workspaces.map((w) => w.id))
        const targetIdSet = new Set(targetIds)
        const targetWorkspaces = workspaces.filter((w) => targetIdSet.has(w.id))
        if (targetWorkspaces.length === 0) {
          rawSnapshot = await scanFleet(workspaces, {
            settings,
            acknowledgedIds,
            discoveryTruncated
          })
        } else {
          const singleResults = await Promise.all(
            targetWorkspaces.map((ws) => scanWorktree(ws, { settings, acknowledgedIds }))
          )

          // Evict any cached entries whose workspaces were removed or transitioned to hidden, plus the rescanned targets
          const keepCached = (id) => visibleIdSet.has(id) && !targetIdSet.has(id)
          const worktrees = latestSnapshot.worktrees.filter((w) => keepCached(w.id))
          const skippedWorktrees = latestSnapshot.skippedWorktrees.filter((w) => keepCached(w.id))
          const failedWorktrees = latestSnapshot.failedWorktrees.filter((w) => keepCached(w.id))
          const findings = latestSnapshot.findings.filter((f) => keepCached(f.workspaceId))

          for (const single of singleResults) {
            if (single.failed) failedWorktrees.push(single.failed)
            else if (single.skipped) skippedWorktrees.push(single.skipped)
            else if (single.summary) {
              worktrees.push(single.summary)
              for (const f of single.findings) findings.push(f)
            }
          }

          rawSnapshot = {
            status: computeScanStatus({ worktrees, failedWorktrees, discoveryTruncated }),
            scanError: null,
            scannedAt: Date.now(),
            discoveryTruncated,
            worktrees,
            skippedWorktrees,
            failedWorktrees,
            skippedFilesTotal: worktrees.reduce(
              (sum, wt) => sum + (wt.partialSkippedFilesCount || 0),
              0
            ),
            findings
          }
        }
      } else {
        rawSnapshot = await scanFleet(workspaces, {
          settings,
          acknowledgedIds,
          discoveryTruncated
        })
      }

      // Merge authoritative acknowledgedIds & latest focus under the mutation lock before publishing
      const committedSnapshot = await enqueueMutation(async () => {
        const finalized = recountSnapshot(
          {
            ...rawSnapshot,
            scanError: null,
            focusedWorkspaceId: currentFocusedWorkspaceId
          },
          acknowledgedIds
        )
        latestSnapshot = finalized
        await writeStoredSnapshot(orca, finalized)
        await updateStatusBar(orca, finalized, null)
        await maybeNotifyCritical(finalized, settings)
        orca.panels.post('guard.updated', { snapshot: finalized, scanning: false })
        return finalized
      })

      orca.log(
        `Scan (${reason}) complete [${committedSnapshot.status}]: ${committedSnapshot.worktrees.length} worktrees, ${committedSnapshot.counts.critical} critical, ${committedSnapshot.counts.warning} warning`
      )
      return committedSnapshot
    } catch (err) {
      if (!lastError) {
        lastError = err instanceof Error ? err.message : String(err)
        orca.log(`Scan (${reason}) failed: ${lastError}`)
        await enqueueMutation(async () => {
          if (latestSnapshot) {
            latestSnapshot = {
              ...latestSnapshot,
              status: 'failed',
              scanError: lastError,
              focusedWorkspaceId: currentFocusedWorkspaceId
            }
            orca.panels.post('guard.updated', { snapshot: latestSnapshot, scanning: false })
          }
          await updateStatusBar(orca, latestSnapshot, lastError)
          orca.panels.post('guard.scanning', { scanning: false, error: lastError })
        })
      }
      throw err
    } finally {
      scanning = false
    }
  }

  async function runScan(reason = 'manual', options = {}) {
    if (inFlightScan) {
      // Queue trailing scan cleanly and resolve queued callers with the trailing batch's own result
      pendingScanReason = reason
      const reqIds = Array.isArray(options.workspaceIds)
        ? options.workspaceIds.filter(Boolean)
        : options.workspaceId
          ? [options.workspaceId]
          : []
      if (reqIds.length === 0) {
        pendingFullScan = true
        pendingScopedWorkspaceIds.clear()
      } else if (!pendingFullScan) {
        for (const id of reqIds) pendingScopedWorkspaceIds.add(id)
      }
      if (!pendingBatchPromise) {
        pendingBatchPromise = new Promise((resolve, reject) => {
          pendingBatchResolve = resolve
          pendingBatchReject = reject
        })
        // Prevent unhandledRejection when background debounced callers ignore the returned promise
        pendingBatchPromise.catch(() => {})
      }
      return pendingBatchPromise
    }

    const runner = (async () => {
      try {
        return await executeScanOnce(reason, options)
      } finally {
        inFlightScan = null
        if (pendingFullScan || pendingScopedWorkspaceIds.size > 0) {
          const nextReason = pendingScanReason
          const runFull = pendingFullScan
          const nextIds = [...pendingScopedWorkspaceIds]
          const resolveBatch = pendingBatchResolve
          const rejectBatch = pendingBatchReject

          pendingFullScan = false
          pendingScopedWorkspaceIds.clear()
          pendingBatchPromise = null
          pendingBatchResolve = null
          pendingBatchReject = null

          const trailingPromise = runFull
            ? runScan(nextReason)
            : runScan(nextReason, { workspaceIds: nextIds })
          trailingPromise.then(
            (snap) => resolveBatch?.(snap),
            (err) => rejectBatch?.(err)
          )
        }
      }
    })()

    inFlightScan = runner
    return runner
  }

  function scheduleDebouncedScan(key, delayMs, reason, options = {}) {
    const existing = activeTimers.get(key)
    if (existing) clearTimeout(existing)
    const timer = setTimeout(() => {
      activeTimers.delete(key)
      void runScan(reason, options).catch(() => {})
    }, delayMs)
    if (typeof timer.unref === 'function') {
      timer.unref()
    }
    activeTimers.set(key, timer)
  }

  // Sync status bar immediately from any cached snapshot
  if (latestSnapshot) {
    latestSnapshot = recountSnapshot(latestSnapshot, acknowledgedIds)
    await updateStatusBar(orca, latestSnapshot, null)
  }

  // Panel request handlers
  disposables.push(
    orca.panels.handle('guard.getState', async () => {
      if (!latestSnapshot && !lastError) {
        try {
          await runScan('initial-panel-open')
        } catch {
          // lastError is already recorded
        }
      } else if (latestSnapshot) {
        await enqueueMutation(async () => {
          latestSnapshot = recountSnapshot(latestSnapshot, acknowledgedIds)
        })
      }
      return {
        snapshot: latestSnapshot,
        scanning,
        lastError
      }
    })
  )

  disposables.push(
    orca.panels.handle('guard.scan', async (input) => {
      const snapshot = await runScan(input?.reason || 'panel-rescan', {
        workspaceId: input?.workspaceId
      })
      return { snapshot }
    })
  )

  disposables.push(
    orca.panels.handle('guard.acknowledge', async ({ findingId, acknowledged }) => {
      if (typeof findingId !== 'string' || !findingId.trim()) {
        throw makeHostError('invalid_params', 'findingId must be a non-empty string.')
      }

      const updated = await enqueueMutation(async () => {
        const nextSet = new Set(acknowledgedIds)
        if (acknowledged) {
          nextSet.add(findingId)
        } else {
          nextSet.delete(findingId)
        }

        // Persist strictly BEFORE mutating in-memory state so storage failures surface honestly
        await writeAcknowledgedIdsStrict(orca, nextSet)
        acknowledgedIds = nextSet

        if (!latestSnapshot) {
          return null
        }

        latestSnapshot = recountSnapshot(latestSnapshot, acknowledgedIds)
        await writeStoredSnapshot(orca, latestSnapshot)
        await updateStatusBar(orca, latestSnapshot, lastError)
        orca.panels.post('guard.updated', { snapshot: latestSnapshot, scanning })
        return latestSnapshot
      })

      if (!updated) {
        const snapshot = await runScan('ack-fallback')
        return { snapshot }
      }
      return { snapshot: updated }
    })
  )

  disposables.push(
    orca.panels.handle('guard.resetAcknowledgements', async () => {
      return enqueueMutation(async () => {
        const clearedCount = acknowledgedIds.size
        const emptySet = new Set()
        await writeAcknowledgedIdsStrict(orca, emptySet)
        acknowledgedIds = emptySet

        if (latestSnapshot) {
          latestSnapshot = recountSnapshot(latestSnapshot, acknowledgedIds)
          await writeStoredSnapshot(orca, latestSnapshot)
          await updateStatusBar(orca, latestSnapshot, lastError)
          orca.panels.post('guard.updated', { snapshot: latestSnapshot, scanning })
        }

        return { snapshot: latestSnapshot, clearedCount }
      })
    })
  )

  disposables.push(
    orca.panels.handle('guard.openFile', async ({ workspaceId, filePath }) => {
      if (typeof workspaceId !== 'string' || !workspaceId.trim()) {
        throw makeHostError('invalid_params', 'workspaceId is required.')
      }

      const knownWorktree = latestSnapshot?.worktrees?.some((w) => w.id === workspaceId)
      if (!knownWorktree) {
        throw makeHostError('invalid_params', `Unknown or unscanned workspaceId: ${workspaceId}`)
      }

      const normalized = normalizePath(filePath)
      if (normalized && normalized !== '.') {
        if (
          isAbsolute(filePath) ||
          normalized.startsWith('/') ||
          normalized.split('/').some((seg) => seg === '..')
        ) {
          throw makeHostError('invalid_params', 'filePath must be a safe workspace-relative path.')
        }
        const matchesFinding = latestSnapshot?.findings?.some(
          (f) => f.workspaceId === workspaceId && normalizePath(f.filePath) === normalized
        )
        if (!matchesFinding) {
          throw makeHostError(
            'invalid_params',
            `Path "${normalized}" does not correspond to a scanned finding in this workspace.`
          )
        }
      }

      await orca.host.call('workspace.open', { workspaceId })
      if (normalized && normalized !== '.') {
        await orca.host.call('editor.open', { workspaceId, path: normalized })
      }
      return { opened: true }
    })
  )

  disposables.push(
    orca.panels.handle('guard.exportReport', async (input) => {
      // Wait for any in-flight or queued scan to settle so exports never present pending state as current
      while (inFlightScan || pendingBatchPromise) {
        const waitTarget = pendingBatchPromise || inFlightScan
        await waitTarget.catch(() => {})
      }

      const baseSnapshot =
        latestSnapshot ||
        (lastError
          ? {
              status: 'failed',
              scanError: lastError,
              scannedAt: Date.now(),
              discoveryTruncated: false,
              worktrees: [],
              skippedWorktrees: [],
              failedWorktrees: [],
              skippedFilesTotal: 0,
              findings: [],
              counts: { critical: 0, warning: 0, info: 0, acknowledged: 0, totalActive: 0 },
              focusedWorkspaceId: currentFocusedWorkspaceId
            }
          : await runScan('export'))
      const reportSnapshot = lastError
        ? { ...baseSnapshot, status: 'failed', scanError: lastError }
        : baseSnapshot
      const scope = input?.scope || input?.workspaceId || 'all'
      const markdown = generateMarkdownReport(reportSnapshot, { scope })
      const dateStamp = new Date(reportSnapshot.scannedAt || Date.now()).toISOString().slice(0, 10)
      return {
        markdown,
        suggestedName: `diff-guard-report-${dateStamp}.md`
      }
    })
  )

  // Command palette / status bar click handler
  disposables.push(
    orca.commands.register('diff-guard.scan', async () => {
      const snapshot = await runScan('command')
      return `Diff Guard [${snapshot.status}]: ${snapshot.counts.critical} critical, ${snapshot.counts.warning} warning, ${snapshot.counts.info} info across ${snapshot.worktrees.length} worktree(s).`
    })
  )

  // Agent & workspace event listeners
  disposables.push(
    orca.events.on('agent.status.changed', async (payload) => {
      if (payload.state !== 'done' && payload.state !== 'waiting') return
      const settings = await readSettings(orca)
      if (settings.autoScanOnAgentDone === false) return
      const targetWorkspaceId = payload.workspaceListId || payload.workspaceId || undefined
      const key = `agent:${targetWorkspaceId || 'fleet'}`
      scheduleDebouncedScan(
        key,
        AGENT_DEBOUNCE_MS,
        `agent-${payload.state}`,
        targetWorkspaceId ? { workspaceId: targetWorkspaceId } : {}
      )
    })
  )

  disposables.push(
    orca.events.on('workspace.created', () => {
      scheduleDebouncedScan('workspace-topology', WORKSPACE_DEBOUNCE_MS, 'workspace-created')
    })
  )

  disposables.push(
    orca.events.on('workspace.removed', () => {
      scheduleDebouncedScan('workspace-topology', WORKSPACE_DEBOUNCE_MS, 'workspace-removed')
    })
  )

  // Live focused workspace sync without requiring a full rescan (monotonic focusVersion prevents stale scan overwrite)
  disposables.push(
    orca.events.on('workspace.changed', async (payload) => {
      const nextFocusedId = payload?.context?.workspaceId ?? null
      focusVersion += 1
      currentFocusedWorkspaceId = nextFocusedId
      await enqueueMutation(async () => {
        if (!latestSnapshot) return
        if (latestSnapshot.focusedWorkspaceId === nextFocusedId) return
        latestSnapshot = {
          ...latestSnapshot,
          focusedWorkspaceId: nextFocusedId
        }
        orca.panels.post('guard.updated', { snapshot: latestSnapshot, scanning })
      })
    })
  )

  // React automatically when user changes Diff Guard settings
  if (typeof orca.settings.onDidChange === 'function') {
    disposables.push(
      orca.settings.onDidChange(() => {
        scheduleDebouncedScan('settings-change', SETTINGS_DEBOUNCE_MS, 'settings-changed')
      })
    )
  }

  // Lightweight initial scan on activation
  await runScan('activate').catch(() => {})
}

export function deactivate() {
  clearAllTimers()
  while (disposables.length > 0) {
    const d = disposables.pop()
    try {
      d?.dispose?.()
    } catch {
      // ignore
    }
  }
}
