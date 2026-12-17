import { isLikelyPlaceholder, redactSecret } from './utils.mjs'

export const KEY_PATTERNS = [
  {
    name: 'AWS Access Key',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g
  },
  {
    name: 'Anthropic API Key',
    regex: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/g
  },
  {
    name: 'OpenAI API Key',
    regex: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/g,
    skipIf: (match) => match.startsWith('sk-ant-')
  },
  {
    name: 'GitHub Token',
    regex: /\b(?:ghp_[A-Za-z0-9]{30,}|gho_[A-Za-z0-9]{30,}|ghu_[A-Za-z0-9]{30,}|ghs_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g
  },
  {
    name: 'npm Access Token',
    regex: /\bnpm_[A-Za-z0-9]{30,}\b/g
  },
  {
    name: 'Stripe Live Key',
    regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g
  },
  {
    name: 'Slack Token',
    regex: /\bxox[baprs]-[0-9]{8,}-[A-Za-z0-9-]{12,}\b/g
  },
  {
    name: 'Google API Key',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g
  }
]

// Shared JSON-escape-aware and quote-delimiter-aware assignment extractors
// Match either double-quoted ("..."), single-quoted ('...'), or unquoted token values.
const AWS_SECRET_ASSIGN_RE =
  /((?:["']?)\b(?:AWS_SECRET_ACCESS_KEY|aws_secret_access_key|awsSecretAccessKey)\b(?:["']?)\s*[:=]\s*)(?:"((?:\\.|[^"\\\r\n]){40,240})"|'((?:\\.|[^'\\\r\n]){40,240})'|([A-Za-z0-9/+=]{40}))/g

const NPM_AUTH_TOKEN_RE =
  /(_authToken\s*=\s*)(?:"((?:\\.|[^"\\\r\n]){12,})"|'((?:\\.|[^'\\\r\n]){12,})'|([^\s"'`;#]{12,}))/g

// Conservative redaction-only pattern for generic credential assignments (respecting matching quote delimiter
// and JSON/JS backslash escapes so apostrophes inside double quotes or escaped chars are always masked).
const GENERIC_QUOTED_ASSIGN_RE =
  /((?:["']?)\b(?:password|passwd|db_pass|db_password|secret|client_secret|api_key|apikey|token|api_token|access_token|auth_token|private_token|bearer_token|refresh_token)\b(?:["']?)\s*[:=]\s*)(?:"((?:\\.|[^"\\\r\n]){6,})"|'((?:\\.|[^'\\\r\n]){6,})')/gi

const GENERIC_ENV_ASSIGNMENT_REDACT_RE =
  /(\b[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|AUTH_TOKEN|ACCESS_TOKEN|API_TOKEN)\s*=\s*)([^\s"'`;#]{6,})/g

const NON_SECRET_LITERALS = new Set([
  'true',
  'false',
  'null',
  'undefined',
  'none',
  'nil',
  'required',
  'optional',
  'string',
  'number',
  'boolean',
  'bearer',
  'basic',
  'oauth',
  'oauth2',
  'unknown',
  'invalid',
  'expired',
  'active'
])

export const PRIVATE_KEY_RE =
  /-----BEGIN (?:(?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----/g

const PRIVATE_KEY_FULL_BLOCK_RE =
  /(-----BEGIN (?:(?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----)[\s\S]*?(-----END (?:(?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----)/g

// Matches a dangling BEGIN private-key header (e.g. single-line diff or truncated block without END)
// up to the end of its quoted string or line, while staying strictly idempotent.
const PRIVATE_KEY_DANGLING_RE =
  /(-----BEGIN (?:(?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----)(?!\s*\*\*\*REDACTED\*\*\*(?:\s+-----END\b|\s*["'`]?$))([^\r\n"'`]*)/g

export const DB_CONN_RE =
  /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/([^:\s/"'`@]*):([^@\s/"'`]+)@(\[[^\]]+\]|[^\s/"'`:?#,]+)/gi

function decodeJsonEscapes(raw, quote = '"') {
  const str = String(raw || '')
  if (quote === '"') {
    try {
      const parsed = JSON.parse(`"${str}"`)
      if (typeof parsed === 'string') return parsed
    } catch {
      // Fall through to permissive escape decoder for non-JSON / partial escapes
    }
  }
  return str
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(Number.parseInt(hex, 16)))
    .replace(/\\([/"'\\])/g, '$1')
}

function isValidAwsSecretValue(raw, quote = '"') {
  const decoded = decodeJsonEscapes(raw, quote)
  if (!/^[A-Za-z0-9/+=]{40}$/.test(decoded)) return false
  if (isLikelyPlaceholder(decoded)) return false
  return true
}

function shouldMaskGenericValue(val, quote = '"') {
  const decoded = decodeJsonEscapes(val, quote).trim()
  if (!decoded) return false
  if (decoded.includes('***REDACTED***')) return false
  if (NON_SECRET_LITERALS.has(decoded.toLowerCase())) return false
  if (/^\d+$/.test(decoded)) return false
  if (isLikelyPlaceholder(decoded)) return false
  return true
}

/**
 * Extract high-confidence assignment secrets (AWS_SECRET_ACCESS_KEY including RFC 8259 JSON escapes
 * such as `\/` and `.NET System.Text.Json` `\u002B`, and `.npmrc` `_authToken`) using the exact
 * same standards-compliant decoding as `redactAllSecrets`.
 */
export function findHighConfidenceAssignmentSecrets(lineText) {
  const results = []
  const text = String(lineText ?? '')
  if (!text) return results

  AWS_SECRET_ASSIGN_RE.lastIndex = 0
  let m
  while ((m = AWS_SECRET_ASSIGN_RE.exec(text)) !== null) {
    const rawVal = m[2] ?? m[3] ?? m[4] ?? ''
    const quote = m[2] !== undefined ? '"' : m[3] !== undefined ? "'" : ''
    if (!rawVal || rawVal.includes('***REDACTED***')) continue
    if (!isValidAwsSecretValue(rawVal, quote)) continue
    results.push({
      name: 'AWS Secret Access Key',
      rawValue: rawVal,
      decodedValue: decodeJsonEscapes(rawVal, quote)
    })
  }

  NPM_AUTH_TOKEN_RE.lastIndex = 0
  while ((m = NPM_AUTH_TOKEN_RE.exec(text)) !== null) {
    const rawVal = m[2] ?? m[3] ?? m[4] ?? ''
    const quote = m[2] !== undefined ? '"' : m[3] !== undefined ? "'" : ''
    const decoded = decodeJsonEscapes(rawVal, quote)
    if (!rawVal || rawVal.includes('***REDACTED***') || isLikelyPlaceholder(decoded)) continue
    results.push({
      name: 'npm Registry Auth Token',
      rawValue: rawVal,
      decodedValue: decoded
    })
  }

  return results
}

/**
 * Redact ALL detected secrets (complete PEM/PGP private key blocks, dangling key payloads,
 * API keys, npm/AWS tokens including JSON-escaped values, DB URI passwords, and recognizable
 * credential assignments with matching quote delimiters) anywhere in `text`.
 *
 * Strictly idempotent: `redactAllSecrets(redactAllSecrets(s)) === redactAllSecrets(s)`.
 */
export function redactAllSecrets(text) {
  let out = String(text ?? '')
  if (!out) return out

  // 1. Redact complete PEM / OpenSSH / PGP private-key blocks first (inline, escaped-\n, or multiline)
  PRIVATE_KEY_FULL_BLOCK_RE.lastIndex = 0
  out = out.replace(PRIVATE_KEY_FULL_BLOCK_RE, '$1 ***REDACTED*** $2')

  // 2. Redact dangling private-key headers + any trailing payload on the same string/line (idempotent)
  PRIVATE_KEY_DANGLING_RE.lastIndex = 0
  out = out.replace(PRIVATE_KEY_DANGLING_RE, '$1 ***REDACTED***')

  // Collapse any duplicate adjacent redaction markers if input was already partially redacted
  out = out.replace(/(?:\*\*\*REDACTED\*\*\*\s*){2,}/g, '***REDACTED*** ')
  out = out.replace(/\*\*\*REDACTED\*\*\*\s+$/g, '***REDACTED***')

  // 3. Redact all DB URI passwords (regardless of host, so no credential leaks in snippets/details)
  DB_CONN_RE.lastIndex = 0
  out = out.replace(DB_CONN_RE, (fullMatch, user, password) => {
    const cleanPass = String(password || '')
    if (!cleanPass || cleanPass.includes('***REDACTED***') || isLikelyPlaceholder(cleanPass)) {
      return fullMatch
    }
    return fullMatch.replace(`${user}:${password}@`, `${user}:${redactSecret(password)}@`)
  })

  // 4. Redact all prefixed API keys / tokens (including npm_ tokens)
  for (const spec of KEY_PATTERNS) {
    spec.regex.lastIndex = 0
    out = out.replace(spec.regex, (token) => {
      if (spec.skipIf && spec.skipIf(token)) return token
      if (isLikelyPlaceholder(token)) return token
      return redactSecret(token)
    })
  }

  // 5. Redact high-confidence credential assignments (AWS_SECRET_ACCESS_KEY w/ JSON & Unicode escapes, _authToken)
  AWS_SECRET_ASSIGN_RE.lastIndex = 0
  out = out.replace(AWS_SECRET_ASSIGN_RE, (fullMatch, prefix, dq, sq, unq) => {
    const rawVal = dq ?? sq ?? unq ?? ''
    const quote = dq !== undefined ? '"' : sq !== undefined ? "'" : ''
    if (!rawVal || rawVal.includes('***REDACTED***') || !isValidAwsSecretValue(rawVal, quote)) {
      return fullMatch
    }
    return `${prefix}${quote}${redactSecret(decodeJsonEscapes(rawVal, quote))}${quote}`
  })

  NPM_AUTH_TOKEN_RE.lastIndex = 0
  out = out.replace(NPM_AUTH_TOKEN_RE, (fullMatch, prefix, dq, sq, unq) => {
    const rawVal = dq ?? sq ?? unq ?? ''
    const quote = dq !== undefined ? '"' : sq !== undefined ? "'" : ''
    const decoded = decodeJsonEscapes(rawVal, quote)
    if (!rawVal || rawVal.includes('***REDACTED***') || isLikelyPlaceholder(decoded)) {
      return fullMatch
    }
    return `${prefix}${quote}${redactSecret(decoded)}${quote}`
  })

  // 6. Redact generic recognizable credential assignments (quote-delimiter & escape aware)
  GENERIC_QUOTED_ASSIGN_RE.lastIndex = 0
  out = out.replace(GENERIC_QUOTED_ASSIGN_RE, (fullMatch, prefix, dq, sq) => {
    const rawVal = dq ?? sq ?? ''
    const quote = dq !== undefined ? '"' : "'"
    if (!shouldMaskGenericValue(rawVal, quote)) return fullMatch
    return `${prefix}${quote}${redactSecret(decodeJsonEscapes(rawVal, quote))}${quote}`
  })

  GENERIC_ENV_ASSIGNMENT_REDACT_RE.lastIndex = 0
  out = out.replace(GENERIC_ENV_ASSIGNMENT_REDACT_RE, (fullMatch, prefix, value) => {
    if (!shouldMaskGenericValue(value)) return fullMatch
    return `${prefix}${redactSecret(value)}`
  })

  return out
}

/**
 * Produce a single-line sanitized display snippet safe for UI, storage, IPC, and Markdown reports.
 */
export function sanitizeSnippet(text, maxLength = 180) {
  const redacted = redactAllSecrets(String(text ?? '')).trim()
  if (redacted.length > maxLength) {
    return `${redacted.slice(0, maxLength - 3)}...`
  }
  return redacted
}

/**
 * Apply centralized redaction across all human-visible text fields of a Finding.
 */
export function sanitizeFinding(finding) {
  return {
    ...finding,
    title: redactAllSecrets(finding.title),
    detail: redactAllSecrets(finding.detail),
    ...(finding.snippet !== undefined ? { snippet: redactAllSecrets(finding.snippet) } : {})
  }
}
