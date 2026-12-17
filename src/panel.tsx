// Build-less declarative TSX panel for Diff Guard.
import {
  atom,
  Badge,
  Box,
  Button,
  Callout,
  CodeView,
  Collapsible,
  EmptyState,
  files,
  Heading,
  IconButton,
  Input,
  on,
  plugin,
  read,
  RelativeTime,
  Row,
  Select,
  Separator,
  set,
  Skeleton,
  Stack,
  Tab,
  Tabs,
  Text,
  type PanelContext,
  type Tone
} from 'orca'
import { formatMarkdownReport, resolveScope } from './format-report'
import type { Category, Finding, ScanSnapshot, Severity, WorktreeSummary } from './protocol'
import { formatSkipReasonLabel } from './report-shared.mjs'

const snapshotAtom = atom<ScanSnapshot | null>(null)
const scanningAtom = atom<boolean>(true)
const errorAtom = atom<string | null>(null)
const noticeAtom = atom<string | null>(null)
const scopeAtom = atom<string>('diff-guard.scope', 'all', { persist: 'plugin' })
const tabAtom = atom<string>('diff-guard.tab', 'active', { persist: 'plugin' })
// Ephemeral local filter state (intentionally not persisted across restarts)
const searchAtom = atom<string>('')
const categoryAtom = atom<string>('all')
const confirmResetAckAtom = atom<boolean>(false)

const CATEGORY_LABELS: Record<Category, string> = {
  secret: 'Secret',
  'supply-chain': 'Supply Chain',
  injection: 'Injection',
  'blast-radius': 'Blast Radius'
}

const CATEGORY_OPTIONS = [
  { value: 'all', label: 'All categories' },
  { value: 'secret', label: 'Secret' },
  { value: 'supply-chain', label: 'Supply Chain' },
  { value: 'injection', label: 'Injection' },
  { value: 'blast-radius', label: 'Blast Radius' }
] as const

function severityTone(severity: Severity): Tone {
  if (severity === 'critical') return 'danger'
  if (severity === 'warning') return 'warning'
  return 'accent'
}

function guessLanguage(filePath: string): string | undefined {
  const lower = filePath.toLowerCase()
  if (lower.endsWith('.ts') || lower.endsWith('.tsx')) return 'typescript'
  if (lower.endsWith('.js') || lower.endsWith('.mjs') || lower.endsWith('.jsx')) return 'javascript'
  if (lower.endsWith('.json')) return 'json'
  if (lower.endsWith('.yml') || lower.endsWith('.yaml')) return 'yaml'
  if (lower.endsWith('.py')) return 'python'
  if (lower.endsWith('.go')) return 'go'
  if (lower.endsWith('.sh') || lower.endsWith('.bash')) return 'bash'
  if (lower.endsWith('.ps1')) return 'powershell'
  if (lower.endsWith('.md')) return 'markdown'
  return undefined
}

function matchesSearchAndCategory(
  finding: Finding,
  queryLower: string,
  category: string
): boolean {
  if (category !== 'all' && finding.category !== category) {
    return false
  }
  if (!queryLower) return true
  const haystack = [
    finding.filePath,
    finding.ruleId,
    finding.title,
    finding.workspaceName,
    finding.branch || ''
  ]
    .join(' ')
    .toLowerCase()
  return haystack.includes(queryLower)
}

function clearFilters(): void {
  set(searchAtom, '')
  set(categoryAtom, 'all')
}

async function loadState(): Promise<void> {
  try {
    const res = await plugin.request('guard.getState')
    set(snapshotAtom, res.snapshot)
    set(scanningAtom, res.scanning)
    set(errorAtom, res.lastError)
  } catch (err) {
    set(scanningAtom, false)
    set(errorAtom, err instanceof Error ? err.message : String(err))
  }
}

async function handleRescan(targetWorkspaceId: string | null): Promise<void> {
  set(scanningAtom, true)
  set(errorAtom, null)
  set(noticeAtom, null)
  try {
    const res = await plugin.request('guard.scan', {
      reason: targetWorkspaceId ? 'panel-rescan-scoped' : 'panel-rescan',
      ...(targetWorkspaceId ? { workspaceId: targetWorkspaceId } : {})
    })
    set(snapshotAtom, res.snapshot)
    set(scanningAtom, false)
  } catch (err) {
    set(scanningAtom, false)
    set(errorAtom, err instanceof Error ? err.message : String(err))
  }
}

async function handleToggleAck(finding: Finding): Promise<void> {
  set(errorAtom, null)
  set(noticeAtom, null)
  set(confirmResetAckAtom, false)
  try {
    const res = await plugin.request('guard.acknowledge', {
      findingId: finding.id,
      acknowledged: !finding.acknowledged
    })
    set(snapshotAtom, res.snapshot)
  } catch (err) {
    set(errorAtom, err instanceof Error ? err.message : String(err))
  }
}

async function handleConfirmResetAck(): Promise<void> {
  set(errorAtom, null)
  set(noticeAtom, null)
  try {
    const res = await plugin.request('guard.resetAcknowledgements')
    if (res.snapshot) {
      set(snapshotAtom, res.snapshot)
    }
    set(confirmResetAckAtom, false)
    set(
      noticeAtom,
      `Cleared ${res.clearedCount} stored acknowledgement${res.clearedCount === 1 ? '' : 's'}.`
    )
  } catch (err) {
    set(confirmResetAckAtom, false)
    set(errorAtom, err instanceof Error ? err.message : String(err))
  }
}

async function handleOpenFile(finding: Finding): Promise<void> {
  set(errorAtom, null)
  try {
    await plugin.request('guard.openFile', {
      workspaceId: finding.workspaceId,
      filePath: finding.filePath
    })
  } catch (err) {
    set(errorAtom, err instanceof Error ? err.message : String(err))
  }
}

async function handleExport(): Promise<void> {
  const snapshot = read(snapshotAtom)
  if (!snapshot || read(scanningAtom)) return

  // Uses the exact same scope resolver as rendering; ephemeral search/category filters do not hide findings from audit exports
  const resolved = resolveScope(snapshot, read(scopeAtom))
  const markdown = formatMarkdownReport(snapshot, resolved.effectiveScope)
  const dateStamp = new Date(snapshot.scannedAt || Date.now()).toISOString().slice(0, 10)
  const hasLocalFilters = Boolean(read(searchAtom).trim() || read(categoryAtom) !== 'all')

  try {
    const res = await files.saveAs({
      suggestedName: `diff-guard-report-${dateStamp}.md`,
      mimeType: 'text/markdown',
      data: markdown
    })
    if (res.status === 'saved') {
      set(
        noticeAtom,
        hasLocalFilters
          ? `Exported report (${resolved.scopeLabel}; search/category filters are not applied to exports).`
          : `Exported redacted report (${resolved.scopeLabel}).`
      )
    }
  } catch (err) {
    set(errorAtom, err instanceof Error ? err.message : String(err))
  }
}

export function setup(ctx: PanelContext): void {
  ctx.subscriptions.push(
    plugin.on('guard.updated', (payload) => {
      set(snapshotAtom, payload.snapshot)
      set(scanningAtom, payload.scanning)
      set(errorAtom, null)
    })
  )
  ctx.subscriptions.push(
    plugin.on('guard.scanning', (payload) => {
      set(scanningAtom, payload.scanning)
      if (payload.error) {
        set(errorAtom, payload.error)
      }
    })
  )
  ctx.subscriptions.push(
    on('workspace.changed', (payload) => {
      const current = read(snapshotAtom)
      if (!current) return
      const nextId = payload?.context?.workspaceId ?? null
      if (current.focusedWorkspaceId !== nextId) {
        set(snapshotAtom, { ...current, focusedWorkspaceId: nextId })
      }
    })
  )
  void loadState()
}

function FindingCard(props: { finding: Finding }) {
  const { finding } = props
  const location =
    typeof finding.line === 'number'
      ? `${finding.filePath}:${finding.line}`
      : finding.filePath
  const isWorktreeSummary = finding.filePath === '.'
  const cardBorder: boolean | Tone = finding.acknowledged
    ? true
    : finding.severity === 'critical'
      ? 'danger'
      : finding.severity === 'warning'
        ? 'warning'
        : true

  return (
    <Box
      key={finding.id}
      border={cardBorder}
      radius="md"
      padding="sm"
      background="card"
      gap="xs"
    >
      <Row justify="between" align="center" gap="xs" wrap>
        <Row gap="xs" align="center" wrap>
          <Badge tone={finding.acknowledged ? 'neutral' : severityTone(finding.severity)}>
            {finding.ruleId}
          </Badge>
          <Badge tone="neutral">{CATEGORY_LABELS[finding.category]}</Badge>
          {finding.severity === 'info' && !finding.acknowledged ? (
            <Badge tone="accent">Info</Badge>
          ) : null}
          {finding.acknowledged ? <Badge tone="success">Ack</Badge> : null}
        </Row>
        <Text size="xs" muted truncate>
          {finding.workspaceName}
          {finding.branch ? ` (${finding.branch})` : ''}
        </Text>
      </Row>

      <Text weight="semibold" size="sm">
        {finding.title}
      </Text>

      <Text size="xs" muted>
        {finding.detail}
      </Text>

      {finding.snippet ? (
        <CodeView
          code={finding.snippet}
          language={guessLanguage(finding.filePath)}
          label={isWorktreeSummary ? `Worktree: ${finding.workspaceName}` : location}
          wrap
          maxHeight="sm"
        />
      ) : (
        <Text size="xs" tone="accent" truncate>
          {isWorktreeSummary ? `Worktree: ${finding.workspaceName}` : location}
        </Text>
      )}

      <Row justify="end" gap="xs">
        <Button
          size="xs"
          variant="outline"
          icon={isWorktreeSummary ? 'folder' : 'file'}
          onPress={() => handleOpenFile(finding)}
        >
          {isWorktreeSummary ? 'Open Worktree' : 'Open File'}
        </Button>
        <Button
          size="xs"
          variant="ghost"
          icon={finding.acknowledged ? 'refresh' : 'check'}
          onPress={() => handleToggleAck(finding)}
        >
          {finding.acknowledged ? 'Restore' : 'Acknowledge'}
        </Button>
      </Row>
    </Box>
  )
}

function CoverageDetails(props: { worktrees: readonly WorktreeSummary[] }) {
  const affected = props.worktrees.filter(
    (wt) =>
      (wt.partialSkippedFilesCount || 0) > 0 || (wt.skippedFileReasons?.binary || 0) > 0
  )
  if (affected.length === 0) return null

  return (
    <Collapsible title="Coverage details" defaultOpen={false}>
      <Stack gap="xs">
        {affected.map((wt) => {
          const entries = Object.entries(wt.skippedFileReasons || {}).filter(
            ([, count]) => count > 0
          )
          return (
            <Box key={wt.id} border radius="sm" padding="xs" background="muted" gap="xs">
              <Text size="xs" weight="semibold" truncate>
                {wt.name}
              </Text>
              {entries.map(([reason, count]) => {
                const samples = wt.skippedFileSamples?.[reason] || []
                return (
                  <Stack key={reason} gap="none">
                    <Text size="xs" muted>
                      {count} {formatSkipReasonLabel(reason)}
                    </Text>
                    {samples.length > 0 ? (
                      <Text size="xs" muted truncate>
                        e.g. {samples.join(', ')}
                      </Text>
                    ) : null}
                  </Stack>
                )
              })}
            </Box>
          )
        })}
        <Text size="xs" muted>
          Limits: untracked text files &lt;= 256 KiB · up to 500 untracked files per worktree ·
          tracked package.json &lt;= 4 MiB.
        </Text>
      </Stack>
    </Collapsible>
  )
}

function FindingsList(props: {
  items: readonly Finding[]
  unfilteredCount: number
  hasActiveFilters: boolean
  emptyTitle: string
  emptyDescription: string
  emptyIcon?: 'check' | 'info' | 'warning'
}) {
  if (props.items.length === 0) {
    if (props.hasActiveFilters && props.unfilteredCount > 0) {
      return (
        <EmptyState
          icon="filter"
          title="No matching findings"
          description={`0 of ${props.unfilteredCount} finding${props.unfilteredCount === 1 ? '' : 's'} matched your search or category filter.`}
        >
          <Button size="xs" variant="outline" onPress={clearFilters}>
            Clear filters
          </Button>
        </EmptyState>
      )
    }
    return (
      <EmptyState
        icon={props.emptyIcon || 'check'}
        title={props.emptyTitle}
        description={props.emptyDescription}
      />
    )
  }

  return (
    <Stack gap="sm">
      {props.items.map((finding) => (
        <FindingCard key={finding.id} finding={finding} />
      ))}
    </Stack>
  )
}

export default function Panel() {
  const snapshot = read(snapshotAtom)
  const scanning = read(scanningAtom)
  const error = read(errorAtom)
  const notice = read(noticeAtom)
  const rawScope = read(scopeAtom)
  const currentTab = read(tabAtom)
  const searchQuery = read(searchAtom)
  const categoryFilter = read(categoryAtom)
  const confirmingResetAck = read(confirmResetAckAtom)

  const worktrees = snapshot?.worktrees ?? []
  const focusedId = snapshot?.focusedWorkspaceId ?? null
  const validIds = new Set(worktrees.map((w) => w.id))
  const resolvedScope = resolveScope(snapshot, rawScope)
  const targetWorkspaceId = resolvedScope.targetWorkspaceId
  const isScoped = targetWorkspaceId !== null

  const scopedFindings = (snapshot?.findings ?? []).filter(
    (f) => !targetWorkspaceId || f.workspaceId === targetWorkspaceId
  )
  const activeFindingsAll = scopedFindings.filter((f) => !f.acknowledged)
  const criticalFindingsAll = activeFindingsAll.filter((f) => f.severity === 'critical')
  const warningFindingsAll = activeFindingsAll.filter((f) => f.severity === 'warning')
  const infoFindingsAll = activeFindingsAll.filter((f) => f.severity === 'info')
  const acknowledgedFindingsAll = scopedFindings.filter((f) => f.acknowledged)

  const queryLower = searchQuery.trim().toLowerCase()
  const hasActiveFilters = Boolean(queryLower || categoryFilter !== 'all')

  const activeFindings = hasActiveFilters
    ? activeFindingsAll.filter((f) => matchesSearchAndCategory(f, queryLower, categoryFilter))
    : activeFindingsAll
  const criticalFindings = hasActiveFilters
    ? criticalFindingsAll.filter((f) => matchesSearchAndCategory(f, queryLower, categoryFilter))
    : criticalFindingsAll
  const warningFindings = hasActiveFilters
    ? warningFindingsAll.filter((f) => matchesSearchAndCategory(f, queryLower, categoryFilter))
    : warningFindingsAll
  const acknowledgedFindings = hasActiveFilters
    ? acknowledgedFindingsAll.filter((f) =>
        matchesSearchAndCategory(f, queryLower, categoryFilter)
      )
    : acknowledgedFindingsAll

  const scopedWorktrees = isScoped
    ? worktrees.filter((w) => w.id === targetWorkspaceId)
    : worktrees
  const failedWorktrees = isScoped
    ? (snapshot?.failedWorktrees ?? []).filter((f) => f.id === targetWorkspaceId)
    : snapshot?.failedWorktrees ?? []
  const skippedWorktrees = isScoped
    ? (snapshot?.skippedWorktrees ?? []).filter((s) => s.id === targetWorkspaceId)
    : snapshot?.skippedWorktrees ?? []
  const partialSkippedFiles = scopedWorktrees.reduce(
    (sum, wt) => sum + (wt.partialSkippedFilesCount || 0),
    0
  )

  const storedAckCount =
    snapshot?.storedAcknowledgedCount ?? snapshot?.counts?.acknowledged ?? acknowledgedFindingsAll.length

  const freshnessAt =
    isScoped && scopedWorktrees[0]?.scannedAt
      ? scopedWorktrees[0].scannedAt
      : snapshot?.scannedAt

  const isFailed = Boolean(error || snapshot?.status === 'failed' || snapshot?.scanError)
  const isPartial = Boolean(
    snapshot &&
      !isFailed &&
      (failedWorktrees.length > 0 ||
        partialSkippedFiles > 0 ||
        (!isScoped && (snapshot.discoveryTruncated || snapshot.status === 'partial')))
  )
  const isNoWorktrees = Boolean(
    snapshot &&
      !isFailed &&
      scopedWorktrees.length === 0 &&
      failedWorktrees.length === 0 &&
      (isScoped || !snapshot.discoveryTruncated)
  )

  const headerTone: Tone = !snapshot
    ? 'neutral'
    : isFailed
      ? 'danger'
      : criticalFindingsAll.length > 0
        ? 'danger'
        : warningFindingsAll.length > 0 || isPartial
          ? 'warning'
          : isNoWorktrees
            ? 'neutral'
            : infoFindingsAll.length > 0
              ? 'accent'
              : 'success'

  const headerLabel = !snapshot
    ? scanning
      ? 'Scanning'
      : 'Ready'
    : isFailed
      ? 'Error'
      : criticalFindingsAll.length > 0
        ? `${criticalFindingsAll.length} Critical`
        : warningFindingsAll.length > 0
          ? `${warningFindingsAll.length} Warning${warningFindingsAll.length === 1 ? '' : 's'}`
          : isPartial
            ? 'Partial'
            : isNoWorktrees
              ? 'No Repos'
              : infoFindingsAll.length > 0
                ? `${infoFindingsAll.length} Info`
                : 'Clear'

  const scopeOptions: { value: string; label: string }[] = [
    { value: 'all', label: `All Worktrees (${worktrees.length})` }
  ]
  if (focusedId && validIds.has(focusedId)) {
    const focusedWt = worktrees.find((w) => w.id === focusedId)
    scopeOptions.push({
      value: 'focused',
      label: `Focused: ${focusedWt?.name ?? 'Current'}`
    })
  }
  for (const wt of worktrees) {
    const suffix = wt.branch ? ` (${wt.branch})` : ''
    scopeOptions.push({
      value: wt.id,
      label: `${wt.name}${suffix}`
    })
  }

  const allEmptyTitle = isFailed
    ? 'Scan failed — status unknown'
    : isNoWorktrees
      ? 'No local Git worktrees found'
      : isPartial
        ? 'Scan incomplete — partial coverage'
        : isScoped
          ? `Worktree clear (${resolvedScope.scopeLabel})`
          : 'All local worktrees clear'

  const allEmptyDescription = isFailed
    ? snapshot?.scanError || error || 'Workspace discovery failed. Click Rescan to retry.'
    : isNoWorktrees
      ? 'Open a local Git worktree in Orca and click Rescan to inspect diff risks.'
      : isPartial
        ? 'Zero findings in scanned files, but some worktrees or files were skipped or failed. Expand Coverage details above.'
        : isScoped
          ? 'No active secret leaks, supply-chain changes, injection patterns, or blast-radius alerts in this worktree.'
          : 'No active secret leaks, supply-chain changes, injection patterns, or blast-radius alerts.'

  const allEmptyIcon: 'check' | 'info' | 'warning' = isFailed || isPartial
    ? 'warning'
    : isNoWorktrees
      ? 'info'
      : 'check'

  const activeTabTotal =
    currentTab === 'critical'
      ? criticalFindingsAll.length
      : currentTab === 'warning'
        ? warningFindingsAll.length
        : currentTab === 'acknowledged'
          ? acknowledgedFindingsAll.length
          : activeFindingsAll.length
  const activeTabShown =
    currentTab === 'critical'
      ? criticalFindings.length
      : currentTab === 'warning'
        ? warningFindings.length
        : currentTab === 'acknowledged'
          ? acknowledgedFindings.length
          : activeFindings.length

  return (
    <Stack gap="sm">
      <Row justify="between" align="center" gap="xs">
        <Row gap="xs" align="center">
          <Heading level={2}>Diff Guard</Heading>
          <Badge tone={headerTone}>{headerLabel}</Badge>
        </Row>
        <Row gap="xs">
          <IconButton
            icon="refresh"
            label="Rescan worktrees"
            tooltip={
              isScoped
                ? `Rescan ${resolvedScope.scopeLabel}`
                : 'Rescan all local Git worktrees'
            }
            variant="outline"
            size="sm"
            disabled={scanning}
            onPress={() => handleRescan(targetWorkspaceId)}
          />
          <IconButton
            icon="download"
            label="Export Markdown report"
            tooltip={
              scanning
                ? 'Wait for scan to finish before exporting'
                : `Export redacted Markdown report (${resolvedScope.scopeLabel})`
            }
            variant="outline"
            size="sm"
            disabled={!snapshot || scanning}
            onPress={handleExport}
          />
        </Row>
      </Row>

      {snapshot ? (
        <Row justify="between" align="center" gap="xs">
          <Text size="xs" muted>
            {scopedWorktrees.length} local worktree{scopedWorktrees.length === 1 ? '' : 's'}
            {infoFindingsAll.length > 0 ? ` · ${infoFindingsAll.length} info` : ''}
          </Text>
          <Text size="xs" muted>
            {scanning ? 'Scanning…' : 'Updated'}{' '}
            {!scanning && freshnessAt ? <RelativeTime at={freshnessAt} format="short" /> : null}
          </Text>
        </Row>
      ) : null}

      {error ? (
        <Callout tone="danger" title="Scan error" icon="error">
          {error}
        </Callout>
      ) : null}

      {isPartial ? (
        <Callout tone="warning" title="Partial scan coverage" icon="warning">
          {[
            snapshot?.discoveryTruncated && !isScoped
              ? 'Workspace or project discovery was truncated/incomplete.'
              : null,
            failedWorktrees.length > 0
              ? `${failedWorktrees.length} worktree(s) failed to scan.`
              : null,
            partialSkippedFiles > 0
              ? `${partialSkippedFiles} file(s) could not be fully inspected.`
              : null
          ]
            .filter(Boolean)
            .join(' ')}
        </Callout>
      ) : null}

      {snapshot ? <CoverageDetails worktrees={scopedWorktrees} /> : null}

      {notice ? (
        <Callout tone="success" title="Status" icon="check">
          {notice}
        </Callout>
      ) : null}

      {!snapshot && scanning ? (
        <Stack gap="xs">
          <Skeleton shape="block" lines={3} label="Scanning local worktrees" />
        </Stack>
      ) : null}

      {snapshot ? (
        <Stack gap="sm">
          <Box columns={4} gap="xs">
            <Box
              border={criticalFindingsAll.length > 0 ? 'danger' : true}
              radius="md"
              padding="xs"
              background={criticalFindingsAll.length > 0 ? 'danger' : 'card'}
              gap="none"
            >
              <Text size="xs" muted>
                Crit
              </Text>
              <Heading level={3}>{criticalFindingsAll.length}</Heading>
            </Box>
            <Box
              border={warningFindingsAll.length > 0 ? 'warning' : true}
              radius="md"
              padding="xs"
              background={warningFindingsAll.length > 0 ? 'warning' : 'card'}
              gap="none"
            >
              <Text size="xs" muted>
                Warn
              </Text>
              <Heading level={3}>{warningFindingsAll.length}</Heading>
            </Box>
            <Box
              border={infoFindingsAll.length > 0 ? 'accent' : true}
              radius="md"
              padding="xs"
              background="card"
              gap="none"
            >
              <Text size="xs" muted>
                Info
              </Text>
              <Heading level={3}>{infoFindingsAll.length}</Heading>
            </Box>
            <Box border radius="md" padding="xs" background="card" gap="none">
              <Text size="xs" muted>
                Ack
              </Text>
              <Heading level={3}>{acknowledgedFindingsAll.length}</Heading>
            </Box>
          </Box>

          <Select
            label="Worktree scope"
            labelHidden
            value={resolvedScope.effectiveScope}
            options={scopeOptions}
            onChange={(value) => {
              set(scopeAtom, value)
              set(noticeAtom, null)
            }}
          />

          <Input
            label="Search findings"
            labelHidden
            type="search"
            placeholder="Search files, rules, worktrees..."
            value={searchQuery}
            onChange={(value) => set(searchAtom, value)}
          />

          <Select
            label="Filter by category"
            labelHidden
            value={categoryFilter}
            options={CATEGORY_OPTIONS}
            onChange={(value) => set(categoryAtom, value)}
          />

          {hasActiveFilters ? (
            <Row justify="between" align="center" gap="xs">
              <Text size="xs" muted>
                Showing {activeTabShown} of {activeTabTotal}
              </Text>
              <Button size="xs" variant="ghost" onPress={clearFilters}>
                Clear filters
              </Button>
            </Row>
          ) : null}

          {failedWorktrees.length > 0 ? (
            <Collapsible
              title={`Failed worktrees (${failedWorktrees.length})`}
              description="These local worktrees could not be inspected cleanly."
              defaultOpen={false}
            >
              <Stack gap="xs">
                {failedWorktrees.map((fail) => (
                  <Box
                    key={fail.id}
                    border="danger"
                    radius="sm"
                    padding="xs"
                    background="card"
                    gap="none"
                  >
                    <Row justify="between" align="center" gap="xs">
                      <Text size="xs" weight="medium" truncate>
                        {fail.name}
                      </Text>
                      <Badge tone="danger">Failed</Badge>
                    </Row>
                    <Text size="xs" muted>
                      {fail.reason}
                    </Text>
                  </Box>
                ))}
              </Stack>
            </Collapsible>
          ) : null}

          {skippedWorktrees.length > 0 ? (
            <Collapsible
              title={`Skipped worktrees (${skippedWorktrees.length})`}
              description="Only local Git worktrees support static diff scanning."
              defaultOpen={false}
            >
              <Stack gap="xs">
                {skippedWorktrees.map((skip) => (
                  <Box key={skip.id} border radius="sm" padding="xs" background="muted" gap="none">
                    <Row justify="between" align="center" gap="xs">
                      <Text size="xs" weight="medium" truncate>
                        {skip.name}
                      </Text>
                      <Badge tone="neutral">{skip.hostId}</Badge>
                    </Row>
                    <Text size="xs" muted>
                      {skip.reason}
                    </Text>
                  </Box>
                ))}
              </Stack>
            </Collapsible>
          ) : null}

          <Separator />

          <Tabs
            label="Filter findings by severity"
            value={currentTab}
            onChange={(value) => {
              set(tabAtom, value)
              set(confirmResetAckAtom, false)
            }}
          >
            <Tab value="active" label={`All (${activeFindingsAll.length})`}>
              <FindingsList
                items={activeFindings}
                unfilteredCount={activeFindingsAll.length}
                hasActiveFilters={hasActiveFilters}
                emptyTitle={allEmptyTitle}
                emptyDescription={allEmptyDescription}
                emptyIcon={allEmptyIcon}
              />
            </Tab>
            <Tab value="critical" label={`Crit (${criticalFindingsAll.length})`}>
              <FindingsList
                items={criticalFindings}
                unfilteredCount={criticalFindingsAll.length}
                hasActiveFilters={hasActiveFilters}
                emptyTitle={
                  isPartial ? 'No critical findings in scanned files' : 'No critical findings'
                }
                emptyDescription="No exposed secrets, private keys, lifecycle hooks, or dangerous execution patterns detected."
                emptyIcon={isPartial ? 'warning' : 'check'}
              />
            </Tab>
            <Tab value="warning" label={`Warn (${warningFindingsAll.length})`}>
              <FindingsList
                items={warningFindings}
                unfilteredCount={warningFindingsAll.length}
                hasActiveFilters={hasActiveFilters}
                emptyTitle="No warnings"
                emptyDescription="No CI/CD, auth-path, prompt injection, or blast-radius warnings detected."
                emptyIcon="check"
              />
            </Tab>
            <Tab value="acknowledged" label={`Ack (${acknowledgedFindingsAll.length})`}>
              <Stack gap="sm">
                {storedAckCount > 0 ? (
                  confirmingResetAck ? (
                    <Box border="warning" radius="md" padding="sm" background="card" gap="xs">
                      <Text size="xs" weight="semibold">
                        Reset {storedAckCount} stored acknowledgement
                        {storedAckCount === 1 ? '' : 's'}?
                      </Text>
                      <Text size="xs" muted>
                        Previously reviewed findings across all worktrees will become active again.
                      </Text>
                      <Row justify="end" gap="xs">
                        <Button
                          size="xs"
                          variant="ghost"
                          onPress={() => set(confirmResetAckAtom, false)}
                        >
                          Cancel
                        </Button>
                        <Button
                          size="xs"
                          variant="solid"
                          tone="danger"
                          onPress={handleConfirmResetAck}
                        >
                          Confirm Reset
                        </Button>
                      </Row>
                    </Box>
                  ) : (
                    <Row justify="between" align="center" gap="xs">
                      <Text size="xs" muted>
                        {storedAckCount} stored acknowledgement
                        {storedAckCount === 1 ? '' : 's'}
                      </Text>
                      <Button
                        size="xs"
                        variant="outline"
                        icon="delete"
                        onPress={() => set(confirmResetAckAtom, true)}
                      >
                        Reset acknowledgements
                      </Button>
                    </Row>
                  )
                ) : null}

                <FindingsList
                  items={acknowledgedFindings}
                  unfilteredCount={acknowledgedFindingsAll.length}
                  hasActiveFilters={hasActiveFilters}
                  emptyTitle="No acknowledged findings"
                  emptyDescription="Findings you mark as reviewed stay persisted locally and appear here."
                  emptyIcon="info"
                />
              </Stack>
            </Tab>
          </Tabs>
        </Stack>
      ) : null}
    </Stack>
  )
}
