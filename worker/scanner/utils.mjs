import { createHash } from 'node:crypto'

/**
 * Normalize relative paths to forward slashes and trim leading ./
 */
export function normalizePath(filePath) {
  return String(filePath || '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
}

/**
 * Non-reversible short SHA-256 digest for content fingerprinting (never leaks raw secrets).
 */
export function hashEvidence(value) {
  return createHash('sha256')
    .update(String(value ?? ''))
    .digest('hex')
    .slice(0, 16)
}

/**
 * Build a deterministic, evidence-bound fingerprint for a finding so Acknowledge state
 * persists while evidence is unchanged, and invalidates if underlying risk evidence changes.
 */
export function makeFindingId(ruleId, workspaceId, filePath, discriminator = '') {
  const hash = createHash('sha256')
    .update(`${ruleId}\0${workspaceId}\0${normalizePath(filePath)}\0${discriminator}`)
    .digest('hex')
    .slice(0, 16)
  return `${ruleId}:${hash}`
}

/**
 * Safely append all elements of `source` into `target` without spread argument stack limits.
 */
export function appendAll(target, source) {
  if (!source || source.length === 0) return target
  for (let i = 0; i < source.length; i++) {
    target.push(source[i])
  }
  return target
}

/**
 * Run async `worker` over `items` with a bounded concurrency limit.
 */
export async function mapWithConcurrency(items, concurrency, worker) {
  const list = Array.from(items || [])
  const results = new Array(list.length)
  if (list.length === 0) return results
  const limit = Math.max(1, Math.min(concurrency, list.length))
  let cursor = 0

  async function runNext() {
    while (cursor < list.length) {
      const idx = cursor++
      results[idx] = await worker(list[idx], idx)
    }
  }

  await Promise.all(Array.from({ length: limit }, () => runNext()))
  return results
}

/**
 * Redact a secret token, preserving at most the first 4 and last 4 characters.
 */
export function redactSecret(secret) {
  const value = String(secret || '')
  if (value.length <= 10) {
    return '***REDACTED***'
  }
  return `${value.slice(0, 4)}***REDACTED***${value.slice(-4)}`
}

/**
 * Replace sensitive substrings inside a code line and clip to a safe display length.
 */
export function buildRedactedSnippet(line, sensitiveValues = [], maxLength = 180) {
  let result = String(line ?? '')
  for (const secret of sensitiveValues) {
    if (!secret) continue
    result = result.split(secret).join(redactSecret(secret))
  }
  result = result.trim()
  if (result.length > maxLength) {
    return `${result.slice(0, maxLength - 3)}...`
  }
  return result
}

const EXPLICIT_PLACEHOLDER_WORDS = [
  'example',
  'placeholder',
  'changeme',
  'change_me',
  'change-me',
  'your_api_key',
  'your-api-key',
  'your_key',
  'your-key',
  'your_token',
  'your-token',
  'your_secret',
  'your-secret',
  'your_password',
  'your-password',
  'redacted',
  'replace_me',
  'replace-me',
  'insert_here'
]

const DELIMITED_TEST_TOKEN_RE =
  /(?:^|[-_])(?:test|mock|dummy|fake|sample|example|demo|stub|placeholder)(?:$|[-_])/i

/**
 * Detect obvious placeholder / low-entropy dummy values without ignoring real random keys
 * that happen to contain short substrings like "todo" or "dev".
 */
export function isLikelyPlaceholder(value) {
  const raw = String(value || '').trim()
  if (!raw) return true
  const lower = raw.toLowerCase()

  if (
    lower.includes('${') ||
    lower.includes('{{') ||
    lower.includes('process.env') ||
    lower.includes('os.environ') ||
    /^<[^>]+>$/.test(raw) ||
    /^\$[a-z_][a-z0-9_]*$/i.test(raw)
  ) {
    return true
  }

  for (const token of EXPLICIT_PLACEHOLDER_WORDS) {
    if (lower.includes(token)) return true
  }

  // Strip known prefix before checking character diversity or delimited test segments
  const core = lower.replace(
    /^(?:sk-proj-|sk-ant-api\d{2}-|sk-ant-|sk_live_|rk_live_|sk-|ghp_|gho_|ghu_|ghs_|github_pat_|xox[baprs]-|akia|asia|aiza)/i,
    ''
  )

  if (DELIMITED_TEST_TOKEN_RE.test(core)) {
    return true
  }

  const alnum = core.replace(/[^a-z0-9]/g, '')
  if (alnum.length >= 6) {
    const uniqueChars = new Set(alnum).size
    if (uniqueChars <= 2) return true
    if (/^(?:0123456789|1234567890|abcdef|xxxxxx|000000|111111)/.test(alnum)) {
      return true
    }
  }

  return false
}

/**
 * Detect whether a path is a test or fixture file.
 * Uses case-sensitive JVM test suffixes so production files like Audit.java or Unit.java
 * are NEVER misclassified as tests.
 */
export function isTestFile(filePath) {
  const norm = normalizePath(filePath)
  const lower = norm.toLowerCase()
  const base = norm.split('/').pop() || ''
  const baseLower = base.toLowerCase()

  if (
    /(?:^|\/)(?:__tests__|tests?|specs?|fixtures?)\//.test(lower) ||
    /\.(?:test|spec)\.[^./]+$/.test(baseLower) ||
    /(?:Test|Tests|IT)\.(?:java|kt|kts|scala)$/.test(base) ||
    /_test\.go$/.test(baseLower) ||
    /^test_.*\.py$/.test(baseLower) ||
    /_test\.py$/.test(baseLower)
  ) {
    return true
  }
  return false
}

const DEFAULT_VENDOR_OR_BUILD_DIRS = new Set([
  'node_modules',
  '.venv',
  'venv',
  '__pycache__',
  '.pytest_cache',
  '.mypy_cache',
  '.ruff_cache',
  'dist',
  'build',
  'target',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  '.cache',
  '.parcel-cache',
  'coverage',
  '.gradle',
  '.mvn',
  'vendor',
  'pods',
  'deriveddata'
])

/**
 * Return true if any directory segment of `filePath` is a known vendor/dependency/build output folder.
 */
export function isVendorOrBuildPath(filePath) {
  const parts = normalizePath(filePath).split('/')
  for (let i = 0; i < parts.length - 1; i++) {
    if (DEFAULT_VENDOR_OR_BUILD_DIRS.has(parts[i].toLowerCase())) {
      return true
    }
  }
  return false
}

/**
 * Detect whether a file path is plain documentation (Markdown / plain text).
 */
export function isDocFile(filePath) {
  const p = normalizePath(filePath).toLowerCase()
  return /\.(?:md|mdx|markdown|txt|rst)$/.test(p)
}

/**
 * Parse comma-separated ignore patterns from user settings.
 */
export function parseIgnorePatterns(raw) {
  if (Array.isArray(raw)) {
    return raw.map((s) => String(s).trim()).filter(Boolean)
  }
  if (typeof raw !== 'string') return []
  return raw
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean)
}

function globToRegExp(pattern) {
  let normalized = normalizePath(pattern)
  if (normalized.endsWith('/')) {
    normalized = `${normalized}**`
  }
  let regex = '^'
  for (let i = 0; i < normalized.length; i++) {
    const ch = normalized[i]
    if (ch === '*') {
      if (normalized[i + 1] === '*') {
        if (normalized[i + 2] === '/') {
          regex += '(?:.*/)?'
          i += 2
        } else {
          regex += '.*'
          i += 1
        }
      } else {
        regex += '[^/]*'
      }
    } else if (ch === '?') {
      regex += '[^/]'
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      regex += `\\${ch}`
    } else {
      regex += ch
    }
  }
  regex += '$'
  return new RegExp(regex, 'i')
}

/**
 * Return true if `filePath` matches any configured ignore pattern.
 */
export function matchesIgnorePatterns(filePath, patterns) {
  if (!patterns || patterns.length === 0) return false
  const norm = normalizePath(filePath)
  for (const pattern of patterns) {
    const clean = normalizePath(pattern)
    if (!clean) continue
    if (clean.endsWith('/') && (norm === clean.slice(0, -1) || norm.startsWith(clean))) {
      return true
    }
    if (!clean.includes('*') && !clean.includes('?') && (norm === clean || norm.startsWith(`${clean}/`))) {
      return true
    }
    if (globToRegExp(clean).test(norm)) {
      return true
    }
  }
  return false
}
