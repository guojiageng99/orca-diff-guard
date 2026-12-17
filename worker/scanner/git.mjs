import { execFile } from 'node:child_process'
import { lstat, open, realpath } from 'node:fs/promises'
import { isAbsolute, join, relative, resolve } from 'node:path'
import { promisify } from 'node:util'
import {
  appendAll,
  isVendorOrBuildPath,
  mapWithConcurrency,
  matchesIgnorePatterns,
  normalizePath
} from './utils.mjs'

const execFileAsync = promisify(execFile)

export const DEFAULT_MAX_UNTRACKED_BYTES = 256 * 1024 // 256 KiB
export const DEFAULT_MAX_UNTRACKED_FILES_READ = 500
const MAX_PACKAGE_JSON_BYTES = 4 * 1024 * 1024 // 4 MiB for tracked package.json manifests
const FILE_READ_CONCURRENCY = 16
const MAX_SKIPPED_SAMPLES_PER_REASON = 5
const GIT_MAX_BUFFER = 16 * 1024 * 1024 // 16 MiB
const GIT_TIMEOUT_MS = 15_000

const PARTIAL_SKIP_REASONS = new Set([
  'too-large',
  'untracked-limit',
  'unreadable',
  'unsafe-path'
])

/**
 * Run a git command safely via execFile (never shell interpolation).
 */
export async function runGit(cwd, args) {
  const { stdout } = await execFileAsync(
    'git',
    ['-c', 'core.quotepath=false', '-c', 'diff.noprefix=false', '-c', 'diff.mnemonicPrefix=false', ...args],
    {
      cwd,
      maxBuffer: GIT_MAX_BUFFER,
      timeout: GIT_TIMEOUT_MS,
      windowsHide: true,
      encoding: 'utf8'
    }
  )
  return stdout
}

/**
 * Probe `dirPath` and classify accurately between:
 * - valid Git worktree (`ok: true, repoRoot`)
 * - genuine non-Git local folder (`ok: false, kind: 'not-git'`)
 * - missing path (`ok: false, kind: 'missing-path'`)
 * - Git executable unavailable (`ok: false, kind: 'git-unavailable'`)
 * - other Git/filesystem failure (`ok: false, kind: 'error'`)
 */
export async function probeGitRepository(dirPath, options = {}) {
  const workspaceKind = options.workspaceKind || null
  let dirStat
  try {
    dirStat = await lstat(dirPath)
  } catch (err) {
    const code = err?.code || ''
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      return {
        ok: false,
        kind: 'missing-path',
        message: `Workspace directory does not exist on disk: ${dirPath}`
      }
    }
    return {
      ok: false,
      kind: 'error',
      message: `Cannot access workspace directory (${code || 'error'}): ${err instanceof Error ? err.message : String(err)}`
    }
  }

  if (!dirStat.isDirectory()) {
    return {
      ok: false,
      kind: 'error',
      message: `Workspace path is not a directory: ${dirPath}`
    }
  }

  let hasDotGitEntry = false
  try {
    await lstat(join(dirPath, '.git'))
    hasDotGitEntry = true
  } catch {
    hasDotGitEntry = false
  }

  try {
    const out = await runGit(dirPath, ['rev-parse', '--show-toplevel'])
    const root = out.trim()
    if (!root) {
      return {
        ok: false,
        kind: 'error',
        message: 'Git returned an empty repository root.'
      }
    }
    return { ok: true, repoRoot: root }
  } catch (err) {
    const code = err?.code || ''
    const stderr = String(err?.stderr || err?.message || '').trim()
    if (code === 'ENOENT') {
      return {
        ok: false,
        kind: 'git-unavailable',
        message: 'Git executable not found in PATH. Install Git and ensure it is available to Orca.'
      }
    }
    if (/not a git repository/i.test(stderr)) {
      if (workspaceKind === 'worktree' || hasDotGitEntry) {
        const sanitized = stderr.split(/\r?\n/)[0]?.slice(0, 180) || 'Broken Git worktree metadata'
        return {
          ok: false,
          kind: 'error',
          message: `Git worktree metadata is broken or unreadable: ${sanitized}`
        }
      }
      return {
        ok: false,
        kind: 'not-git',
        message: 'Not a Git repository.'
      }
    }
    if (err?.killed || code === 'ETIMEDOUT') {
      return {
        ok: false,
        kind: 'error',
        message: 'Timed out while probing Git repository.'
      }
    }
    const sanitized = stderr.split(/\r?\n/)[0]?.slice(0, 180) || 'Unknown Git error'
    return {
      ok: false,
      kind: 'error',
      message: `Git repository check failed: ${sanitized}`
    }
  }
}

/**
 * Resolve the Git repository top-level directory, or null if `dirPath` is not in a Git worktree.
 */
export async function getGitRepoRoot(dirPath) {
  const probe = await probeGitRepository(dirPath)
  return probe.ok ? probe.repoRoot : null
}

/**
 * Check whether `dirPath` is inside a Git working tree.
 */
export async function isGitRepository(dirPath) {
  const probe = await probeGitRepository(dirPath)
  return probe.ok
}

async function hasHeadCommit(repoRoot) {
  try {
    await runGit(repoRoot, ['rev-parse', '--verify', 'HEAD'])
    return true
  } catch {
    return false
  }
}

async function readGitObject(repoRoot, spec) {
  try {
    return await runGit(repoRoot, ['show', spec])
  } catch {
    return null
  }
}

/**
 * Parse `git status --porcelain=v1 -z` output into structured file status entries,
 * keeping indexStatus and workTreeStatus distinct so staged additions remain visible
 * even if the working-tree copy is subsequently deleted (e.g. `AD` / `MD`).
 */
export function parseStatusPorcelainZ(raw) {
  if (!raw) return []
  const tokens = raw.split('\0')
  const entries = []

  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i]
    if (!token || token.length < 4) continue

    const indexStatus = token[0]
    const workTreeStatus = token[1]
    const filePath = normalizePath(token.slice(3))
    let oldPath

    if (
      indexStatus === 'R' ||
      indexStatus === 'C' ||
      workTreeStatus === 'R' ||
      workTreeStatus === 'C'
    ) {
      const next = tokens[i + 1]
      if (next) {
        oldPath = normalizePath(next)
        i += 1
      }
    }

    const hasStagedPresence =
      indexStatus !== ' ' && indexStatus !== '?' && indexStatus !== 'D' && indexStatus !== '!'

    let status = 'modified'
    if (indexStatus === '?' && workTreeStatus === '?') {
      status = 'untracked'
    } else if (indexStatus === 'R' || workTreeStatus === 'R') {
      status = 'renamed'
    } else if (indexStatus === 'A' || workTreeStatus === 'A') {
      status = 'added'
    } else if (indexStatus === 'D' || (workTreeStatus === 'D' && !hasStagedPresence)) {
      status = 'deleted'
    }

    entries.push({
      filePath,
      ...(oldPath ? { oldPath } : {}),
      indexStatus,
      workTreeStatus,
      workTreeDeleted: workTreeStatus === 'D',
      hasStagedPresence,
      status
    })
  }

  return entries
}

function cleanDiffHeaderPath(rawPath, prefix) {
  // Git appends a trailing tab to ---/+++ headers when filenames contain spaces
  let cleaned = String(rawPath || '').replace(/\t+$/, '')
  if (prefix && cleaned.startsWith(prefix)) {
    cleaned = cleaned.slice(prefix.length)
  }
  return normalizePath(cleaned)
}

/**
 * Parse `git diff --unified=0 --no-color --src-prefix=a/ --dst-prefix=b/` output
 * into per-file added/removed line records.
 *
 * Strictly tracks hunk line counts so content lines inside hunks that resemble diff
 * headers (e.g. `+++ b/fake.js`) can never hijack parser state.
 */
export function parseUnifiedDiff(diffText, source = 'unstaged') {
  const byFile = new Map()
  if (!diffText) return byFile

  const lines = diffText.split(/\r?\n/)
  let currentFile = null
  let currentRecord = null
  let oldLine = 0
  let newLine = 0
  let remOld = 0
  let remNew = 0
  let inHunk = false

  function ensureRecord(filePath) {
    const norm = normalizePath(filePath)
    let rec = byFile.get(norm)
    if (!rec) {
      rec = {
        filePath: norm,
        addedLines: [],
        removedLines: [],
        addedCount: 0,
        removedCount: 0
      }
      byFile.set(norm, rec)
    }
    return rec
  }

  for (let idx = 0; idx < lines.length; idx++) {
    const rawLine = lines[idx]

    if (inHunk && (remOld > 0 || remNew > 0)) {
      if (rawLine.startsWith('\\ No newline at end of file')) {
        continue
      }
      if (rawLine.startsWith('+') && remNew > 0) {
        currentRecord.addedLines.push({
          line: newLine,
          content: rawLine.slice(1),
          source
        })
        currentRecord.addedCount += 1
        newLine += 1
        remNew -= 1
        if (remOld <= 0 && remNew <= 0) inHunk = false
        continue
      }
      if (rawLine.startsWith('-') && remOld > 0) {
        currentRecord.removedLines.push({
          line: oldLine,
          content: rawLine.slice(1),
          source
        })
        currentRecord.removedCount += 1
        oldLine += 1
        remOld -= 1
        if (remOld <= 0 && remNew <= 0) inHunk = false
        continue
      }
      if (rawLine.startsWith(' ') && remOld > 0 && remNew > 0) {
        oldLine += 1
        newLine += 1
        remOld -= 1
        remNew -= 1
        if (remOld <= 0 && remNew <= 0) inHunk = false
        continue
      }
      // Malformed / unexpected end of hunk — fall through to header parsing
      inHunk = false
      remOld = 0
      remNew = 0
    }

    if (rawLine.startsWith('diff --git ')) {
      inHunk = false
      remOld = 0
      remNew = 0
      currentFile = null
      currentRecord = null
      const m = /^diff --git a\/(.+?) b\/(.+)$/.exec(rawLine)
      if (m) {
        currentFile = normalizePath(m[2])
        currentRecord = ensureRecord(currentFile)
      }
      continue
    }

    if (rawLine.startsWith('--- ')) {
      const rest = rawLine.slice(4)
      if (!currentFile && rest !== '/dev/null') {
        currentFile = cleanDiffHeaderPath(rest, 'a/')
        currentRecord = ensureRecord(currentFile)
      }
      continue
    }

    if (rawLine.startsWith('+++ ')) {
      const rest = rawLine.slice(4)
      if (rest !== '/dev/null') {
        currentFile = cleanDiffHeaderPath(rest, 'b/')
        currentRecord = ensureRecord(currentFile)
      }
      continue
    }

    if (rawLine.startsWith('@@ ')) {
      const m = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(rawLine)
      if (m && currentRecord) {
        oldLine = Number.parseInt(m[1], 10)
        remOld = m[2] === undefined ? 1 : Number.parseInt(m[2], 10)
        newLine = Number.parseInt(m[3], 10)
        remNew = m[4] === undefined ? 1 : Number.parseInt(m[4], 10)
        inHunk = remOld > 0 || remNew > 0
      }
    }
  }

  return byFile
}

/**
 * Parse `git diff --numstat -z` output into per-file net line counts.
 */
export function parseNumstatZ(raw) {
  const byFile = new Map()
  if (!raw) return byFile
  const tokens = raw.split('\0')

  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i]
    if (!token) continue
    const parts = token.split('\t')
    if (parts.length < 3) continue
    const added = parts[0] === '-' ? 0 : Number.parseInt(parts[0], 10) || 0
    const removed = parts[1] === '-' ? 0 : Number.parseInt(parts[1], 10) || 0
    let filePath = parts.slice(2).join('\t')

    // Rename form in `git diff --numstat -z`: `added\tremoved\t\0oldPath\0newPath\0`
    if (filePath === '') {
      const newPath = tokens[i + 2]
      if (newPath) {
        filePath = newPath
        i += 2
      } else {
        continue
      }
    }

    byFile.set(normalizePath(filePath), { added, removed })
  }

  return byFile
}

function isContainedPath(rootReal, targetReal) {
  const a = process.platform === 'win32' ? resolve(rootReal).toLowerCase() : resolve(rootReal)
  const b = process.platform === 'win32' ? resolve(targetReal).toLowerCase() : resolve(targetReal)
  const rel = relative(a, b)
  if (!rel || rel === '') return false
  if (rel.startsWith('..') || isAbsolute(rel)) return false
  return true
}

/**
 * Verify that `relPath` has no symlink/junction ancestors and canonically resolves
 * strictly inside `repoRootReal`, then read its buffer safely via an open file handle.
 */
export async function safeReadContainedFile(
  repoRoot,
  repoRootReal,
  relPath,
  maxBytes = DEFAULT_MAX_UNTRACKED_BYTES
) {
  const norm = normalizePath(relPath)
  if (!norm || isAbsolute(norm)) {
    return { buffer: null, skippedReason: 'unsafe-path' }
  }
  const segments = norm.split('/')
  if (segments.some((s) => !s || s === '.' || s === '..')) {
    return { buffer: null, skippedReason: 'unsafe-path' }
  }

  // Reject any symlink or Windows directory junction along the ancestor chain
  let walkPath = repoRoot
  for (let i = 0; i < segments.length; i++) {
    walkPath = join(walkPath, segments[i])
    let st
    try {
      st = await lstat(walkPath)
    } catch {
      return { buffer: null, skippedReason: 'unreadable' }
    }
    if (st.isSymbolicLink()) {
      return { buffer: null, skippedReason: 'unsafe-path' }
    }
    const isLast = i === segments.length - 1
    if (!isLast && !st.isDirectory()) {
      return { buffer: null, skippedReason: 'unsafe-path' }
    }
    if (isLast && !st.isFile()) {
      return { buffer: null, skippedReason: 'not-file' }
    }
  }

  let realTarget
  try {
    realTarget = await realpath(walkPath)
  } catch {
    return { buffer: null, skippedReason: 'unreadable' }
  }

  if (!isContainedPath(repoRootReal, realTarget)) {
    return { buffer: null, skippedReason: 'unsafe-path' }
  }

  let fh
  try {
    fh = await open(realTarget, 'r')
    const st = await fh.stat()
    if (!st.isFile()) {
      return { buffer: null, skippedReason: 'not-file' }
    }
    if (st.size > maxBytes) {
      return { buffer: null, skippedReason: 'too-large' }
    }
    const buffer = await fh.readFile()
    if (buffer.length > maxBytes) {
      return { buffer: null, skippedReason: 'too-large' }
    }
    return { buffer, skippedReason: null }
  } catch {
    return { buffer: null, skippedReason: 'unreadable' }
  } finally {
    if (fh) {
      await fh.close().catch(() => {})
    }
  }
}

/**
 * Read a small untracked text file safely within `repoRoot`, rejecting symlinks,
 * Windows junctions, binaries, and oversized files.
 */
export async function readUntrackedTextFile(
  repoRoot,
  relPath,
  maxBytes = DEFAULT_MAX_UNTRACKED_BYTES,
  repoRootRealOverride = null
) {
  let repoRootReal = repoRootRealOverride
  if (!repoRootReal) {
    try {
      repoRootReal = await realpath(repoRoot)
    } catch {
      return { addedLines: [], addedCount: 0, skippedReason: 'unreadable' }
    }
  }

  const { buffer, skippedReason } = await safeReadContainedFile(
    repoRoot,
    repoRootReal,
    relPath,
    maxBytes
  )
  if (skippedReason || !buffer) {
    return { addedLines: [], addedCount: 0, skippedReason: skippedReason || 'unreadable' }
  }

  // Binary check: scan first 8 KiB for NUL byte
  const probeLen = Math.min(buffer.length, 8192)
  for (let i = 0; i < probeLen; i++) {
    if (buffer[i] === 0) {
      return { addedLines: [], addedCount: 0, skippedReason: 'binary' }
    }
  }

  const text = buffer.toString('utf8')
  if (text.length === 0) {
    return { addedLines: [], addedCount: 0 }
  }

  const rawLines = text.split(/\r?\n/)
  if (rawLines.length > 0 && rawLines[rawLines.length - 1] === '') {
    rawLines.pop()
  }

  const addedLines = new Array(rawLines.length)
  for (let idx = 0; idx < rawLines.length; idx++) {
    addedLines[idx] = {
      line: idx + 1,
      content: rawLines[idx],
      source: 'untracked'
    }
  }

  return {
    addedLines,
    addedCount: addedLines.length
  }
}

/**
 * Collect all staged, unstaged, and untracked changes for a local Git worktree.
 */
export async function collectWorktreeChanges(workspacePath, options = {}) {
  const ignorePatterns = options.ignorePatterns || []
  const maxUntrackedBytes = options.maxUntrackedBytes ?? DEFAULT_MAX_UNTRACKED_BYTES
  const maxUntrackedFilesRead =
    options.maxUntrackedFilesRead ?? DEFAULT_MAX_UNTRACKED_FILES_READ
  const skipVendorDirs = options.skipVendorDirs !== false

  const shouldSkipPath = (filePath) =>
    (skipVendorDirs && isVendorOrBuildPath(filePath)) ||
    matchesIgnorePatterns(filePath, ignorePatterns)

  const probe = await probeGitRepository(workspacePath, {
    workspaceKind: options.workspaceKind
  })
  if (!probe.ok) {
    if (probe.kind === 'not-git') {
      return {
        isGitRepo: false,
        files: [],
        totalFiles: 0,
        totalAddedLines: 0,
        totalRemovedLines: 0,
        totalChangedLines: 0,
        skippedFilesCount: 0,
        partialSkippedFilesCount: 0,
        skippedFileReasons: {},
        skippedFileSamples: {}
      }
    }
    const err = new Error(probe.message)
    err.probeKind = probe.kind
    throw err
  }
  const repoRoot = probe.repoRoot

  const repoRootReal = await realpath(repoRoot)
  const headExists = await hasHeadCommit(repoRoot)

  const diffFlags = ['--unified=0', '--no-color', '--src-prefix=a/', '--dst-prefix=b/']
  const [statusRaw, unstagedRaw, stagedRaw, numstatRaw, unstagedNumstatRaw] = await Promise.all([
    runGit(repoRoot, ['status', '--porcelain=v1', '-z', '-uall']),
    runGit(repoRoot, ['diff', ...diffFlags]),
    runGit(repoRoot, ['diff', '--cached', ...diffFlags]),
    headExists
      ? runGit(repoRoot, ['diff', '--numstat', '-z', 'HEAD'])
      : runGit(repoRoot, ['diff', '--cached', '--numstat', '-z']),
    headExists ? Promise.resolve('') : runGit(repoRoot, ['diff', '--numstat', '-z'])
  ])

  const statusEntries = parseStatusPorcelainZ(statusRaw)
  const unstagedMap = parseUnifiedDiff(unstagedRaw, 'unstaged')
  const stagedMap = parseUnifiedDiff(stagedRaw, 'staged')
  const netNumstatMap = parseNumstatZ(numstatRaw)
  const unbornUnstagedNumstatMap = headExists ? new Map() : parseNumstatZ(unstagedNumstatRaw)

  const fileMap = new Map()

  for (const entry of statusEntries) {
    if (shouldSkipPath(entry.filePath) && (!entry.oldPath || shouldSkipPath(entry.oldPath))) {
      continue
    }
    fileMap.set(entry.filePath, {
      filePath: entry.filePath,
      ...(entry.oldPath ? { oldPath: entry.oldPath } : {}),
      indexStatus: entry.indexStatus,
      workTreeStatus: entry.workTreeStatus,
      workTreeDeleted: entry.workTreeDeleted,
      hasStagedPresence: entry.hasStagedPresence,
      status: entry.status,
      addedLines: [],
      removedLines: [],
      addedCount: 0,
      removedCount: 0,
      netAddedCount: 0,
      netRemovedCount: 0
    })
  }

  function mergeDiffMap(diffMap) {
    for (const [filePath, rec] of diffMap.entries()) {
      if (shouldSkipPath(filePath)) continue
      let target = fileMap.get(filePath)
      if (!target) {
        target = {
          filePath,
          indexStatus: ' ',
          workTreeStatus: 'M',
          workTreeDeleted: false,
          hasStagedPresence: false,
          status: 'modified',
          addedLines: [],
          removedLines: [],
          addedCount: 0,
          removedCount: 0,
          netAddedCount: 0,
          netRemovedCount: 0
        }
        fileMap.set(filePath, target)
      }
      appendAll(target.addedLines, rec.addedLines)
      appendAll(target.removedLines, rec.removedLines)
      target.addedCount += rec.addedCount
      target.removedCount += rec.removedCount
    }
  }

  mergeDiffMap(stagedMap)
  mergeDiffMap(unstagedMap)

  // Apply net line metrics (HEAD..working tree) so double-edited lines are not double-counted in BLR-002.
  // On unborn HEAD repos, combine staged additions with net unstaged expansion (`staged + unstagedAdded - unstagedRemoved`).
  for (const [filePath, stat] of netNumstatMap.entries()) {
    const target = fileMap.get(filePath)
    if (!target) continue
    if (headExists) {
      target.netAddedCount = stat.added
      target.netRemovedCount = stat.removed
    } else {
      const unstagedStat = unbornUnstagedNumstatMap.get(filePath)
      if (unstagedStat && !target.workTreeDeleted) {
        target.netAddedCount = Math.max(0, stat.added + unstagedStat.added - unstagedStat.removed)
        target.netRemovedCount = 0
      } else {
        target.netAddedCount = stat.added
        target.netRemovedCount = stat.removed
      }
    }
  }

  // Read untracked small text files with bounded concurrency and canonical boundary enforcement
  const untrackedFiles = [...fileMap.values()].filter((f) => f.status === 'untracked')
  const readableUntracked = untrackedFiles.slice(0, maxUntrackedFilesRead)
  for (let i = maxUntrackedFilesRead; i < untrackedFiles.length; i++) {
    untrackedFiles[i].skippedReason = 'untracked-limit'
  }

  await mapWithConcurrency(readableUntracked, FILE_READ_CONCURRENCY, async (file) => {
    const readRes = await readUntrackedTextFile(
      repoRoot,
      file.filePath,
      maxUntrackedBytes,
      repoRootReal
    )
    appendAll(file.addedLines, readRes.addedLines)
    file.addedCount += readRes.addedCount
    file.netAddedCount = readRes.addedCount
    if (readRes.skippedReason) {
      file.skippedReason = readRes.skippedReason
    }
  })

  // Load structured package.json snapshots (baseline, staged, working) for accurate SUP-001 JSON inspection
  const packageJsonFiles = [...fileMap.values()].filter((f) => {
    const base = (f.filePath.split('/').pop() || '').toLowerCase()
    return base === 'package.json' && f.status !== 'deleted'
  })

  await mapWithConcurrency(packageJsonFiles, FILE_READ_CONCURRENCY, async (file) => {
    const baseSpecPath = file.oldPath || file.filePath
    const [baseJsonText, stagedJsonText, workingRes] = await Promise.all([
      headExists ? readGitObject(repoRoot, `HEAD:${baseSpecPath}`) : Promise.resolve(null),
      file.hasStagedPresence ? readGitObject(repoRoot, `:${file.filePath}`) : Promise.resolve(null),
      file.workTreeDeleted
        ? Promise.resolve({ buffer: null, skippedReason: null })
        : safeReadContainedFile(repoRoot, repoRootReal, file.filePath, MAX_PACKAGE_JSON_BYTES)
    ])

    if (workingRes?.skippedReason && !file.skippedReason) {
      file.skippedReason = workingRes.skippedReason
    }

    file.packageJsonSnapshots = {
      baseText: baseJsonText,
      stagedText: stagedJsonText,
      workingText: workingRes?.buffer ? workingRes.buffer.toString('utf8') : null,
      stagedUnreadable: Boolean(file.hasStagedPresence && typeof stagedJsonText !== 'string'),
      workingUnreadable: Boolean(!file.workTreeDeleted && !workingRes?.buffer)
    }
  })

  const files = [...fileMap.values()].sort((a, b) => a.filePath.localeCompare(b.filePath))
  let totalAddedLines = 0
  let totalRemovedLines = 0
  let skippedFilesCount = 0
  let partialSkippedFilesCount = 0
  const skippedFileReasons = {}
  const skippedFileSamples = {}

  for (const f of files) {
    // Prefer net counts when available (avoids staged+unstaged double counting)
    const fileAdded = f.netAddedCount || (f.status === 'untracked' ? f.addedCount : 0)
    const fileRemoved = f.netRemovedCount || 0
    totalAddedLines += fileAdded
    totalRemovedLines += fileRemoved

    if (f.skippedReason) {
      skippedFilesCount += 1
      skippedFileReasons[f.skippedReason] = (skippedFileReasons[f.skippedReason] || 0) + 1
      if (PARTIAL_SKIP_REASONS.has(f.skippedReason)) {
        partialSkippedFilesCount += 1
        if (!skippedFileSamples[f.skippedReason]) {
          skippedFileSamples[f.skippedReason] = []
        }
        if (skippedFileSamples[f.skippedReason].length < MAX_SKIPPED_SAMPLES_PER_REASON) {
          skippedFileSamples[f.skippedReason].push(f.filePath)
        }
      }
    }
  }

  return {
    isGitRepo: true,
    repoRoot,
    files,
    totalFiles: files.length,
    totalAddedLines,
    totalRemovedLines,
    totalChangedLines: totalAddedLines + totalRemovedLines,
    skippedFilesCount,
    partialSkippedFilesCount,
    skippedFileReasons,
    skippedFileSamples
  }
}
