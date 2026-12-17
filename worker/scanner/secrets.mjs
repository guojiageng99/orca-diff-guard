import {
  DB_CONN_RE,
  findHighConfidenceAssignmentSecrets,
  KEY_PATTERNS,
  PRIVATE_KEY_RE,
  redactAllSecrets,
  sanitizeSnippet
} from './redaction.mjs'
import {
  hashEvidence,
  isLikelyPlaceholder,
  makeFindingId,
  normalizePath
} from './utils.mjs'

const SAFE_DB_HOSTS = new Set([
  'localhost',
  '127.0.0.1',
  '0.0.0.0',
  '::1',
  'host.docker.internal',
  'example.com',
  'db.example.com',
  'database.example.com',
  'postgres',
  'mysql',
  'redis',
  'mongo',
  'mongodb'
])

const SAFE_ENV_SUFFIX_RE = /\.(?:example|template|sample|dist|defaults|schema|spec|md)$/i

/**
 * Return true if `filePath` is an example/template env file that should not trigger SEC-004/SEC-003.
 */
export function isEnvTemplateFile(filePath) {
  const base = normalizePath(filePath).split('/').pop() || ''
  if (!base.toLowerCase().startsWith('.env')) return false
  return SAFE_ENV_SUFFIX_RE.test(base)
}

/**
 * Return true if `filePath` is a sensitive environment or private key file (SEC-004).
 */
export function isSensitiveFile(filePath) {
  const norm = normalizePath(filePath)
  const base = (norm.split('/').pop() || '').toLowerCase()

  if (base === '.env' || base.startsWith('.env.')) {
    return !SAFE_ENV_SUFFIX_RE.test(base)
  }

  if (
    base === 'id_rsa' ||
    base === 'id_ed25519' ||
    base === 'id_ecdsa' ||
    base === 'id_dsa' ||
    base === '.npmrc.secret' ||
    base === 'credentials.json' ||
    base === 'service-account.json'
  ) {
    return true
  }

  if (/\.(?:pem|p12|pfx|key|jks|keystore)$/.test(base) && !base.endsWith('.pub')) {
    return true
  }

  return false
}

function isSafeDbHost(host) {
  const clean = String(host || '').toLowerCase().replace(/^\[|\]$/g, '')
  if (!clean) return true
  if (SAFE_DB_HOSTS.has(clean)) return true
  if (clean.endsWith('.local') || clean.endsWith('.example') || clean.endsWith('.example.com')) {
    return true
  }
  if (clean.includes('${') || clean.includes('{{') || clean.startsWith('<')) {
    return true
  }
  return false
}

function isSafeDbPassword(password) {
  const clean = String(password || '').trim()
  if (!clean) return true
  // Only ignore template expressions and explicit placeholder markers; do NOT ignore weak hardcoded
  // remote passwords such as "root" or "admin" on non-localhost hosts.
  return isLikelyPlaceholder(clean)
}

function fileHasActiveContent(file) {
  if (file.hasStagedPresence) return true
  return file.status !== 'deleted'
}

const PUBLIC_CERT_HEADER_RE =
  /-----BEGIN (?:(?:X509 |TRUSTED )?CERTIFICATE|PUBLIC KEY|RSA PUBLIC KEY|EC PUBLIC KEY)-----/

/**
 * Return true when a `.pem` file's inspected lines contain ONLY public certificate / public key
 * material and zero private key headers, avoiding false-positive SEC-004 alerts on CA bundles.
 */
function isPublicCertOnlyPem(filePath, addedLines) {
  if (!normalizePath(filePath).toLowerCase().endsWith('.pem')) return false
  if (!Array.isArray(addedLines) || addedLines.length === 0) return false
  let sawPublic = false
  for (const entry of addedLines) {
    const text = entry?.content || ''
    PRIVATE_KEY_RE.lastIndex = 0
    if (PRIVATE_KEY_RE.test(text)) return false
    if (PUBLIC_CERT_HEADER_RE.test(text)) sawPublic = true
  }
  return sawPublic
}

/**
 * Scan worktree files for leaked secrets, private keys, DB credentials, and sensitive env/key files.
 */
export function scanSecrets(worktreeDiff, context) {
  const findings = []
  const seen = new Set()

  for (const file of worktreeDiff.files) {
    const filePath = normalizePath(file.filePath)
    if (!fileHasActiveContent(file)) continue

    // SEC-004: Sensitive env or private key file present in active/staged changes
    if (isSensitiveFile(filePath) && !isPublicCertOnlyPem(filePath, file.addedLines)) {
      const contentHash = hashEvidence(
        (file.addedLines || []).map((l) => `${l.line}:${l.content}`).join('\n') || file.status
      )
      const id = makeFindingId(
        'SEC-004',
        context.workspaceId,
        filePath,
        `${context.branch || ''}:${file.status}:${contentHash}`
      )
      if (!seen.has(id)) {
        seen.add(id)
        findings.push({
          id,
          ruleId: 'SEC-004',
          severity: 'critical',
          category: 'secret',
          title: 'Sensitive credential or environment file in worktree changes',
          detail: `File "${filePath}" (${file.status}) may contain production secrets or private key material and should not be committed.`,
          workspaceId: context.workspaceId,
          workspaceName: context.workspaceName,
          branch: context.branch,
          filePath,
          snippet: `${file.status.toUpperCase()}: ${filePath}`
        })
      }
    }

    const templateEnv = isEnvTemplateFile(filePath)

    for (const entry of file.addedLines || []) {
      const lineText = entry.content || ''
      if (!lineText.trim()) continue

      // Pre-compute fully redacted line once so no coexisting secret can ever leak across rules
      const safeLineSnippet = sanitizeSnippet(lineText)

      // SEC-001: Cloud / AI / Code / npm platform API keys & high-confidence secret assignments
      const matchedSecrets = []
      const matchedProviders = []
      for (const spec of KEY_PATTERNS) {
        spec.regex.lastIndex = 0
        let m
        while ((m = spec.regex.exec(lineText)) !== null) {
          const token = m[0]
          if (spec.skipIf && spec.skipIf(token)) continue
          if (isLikelyPlaceholder(token)) continue
          matchedSecrets.push(token)
          if (!matchedProviders.includes(spec.name)) {
            matchedProviders.push(spec.name)
          }
        }
      }

      for (const hit of findHighConfidenceAssignmentSecrets(lineText)) {
        matchedSecrets.push(hit.decodedValue)
        if (!matchedProviders.includes(hit.name)) {
          matchedProviders.push(hit.name)
        }
      }

      if (matchedSecrets.length > 0) {
        const providerLabel = matchedProviders.join(', ')
        // Hash raw secret values (non-reversible SHA-256) so swapping in a different key
        // with the same prefix/suffix invalidates any previous acknowledgement.
        const evidenceDigest = hashEvidence(matchedSecrets.join('\0'))
        const id = makeFindingId(
          'SEC-001',
          context.workspaceId,
          filePath,
          `${context.branch || ''}:${entry.line}:${evidenceDigest}`
        )
        if (!seen.has(id)) {
          seen.add(id)
          findings.push({
            id,
            ruleId: 'SEC-001',
            severity: 'critical',
            category: 'secret',
            title: `Hardcoded ${providerLabel} detected`,
            detail: `Added line ${entry.line} matches a ${providerLabel} credential format. Remove it from source control and rotate the key if exposed.`,
            workspaceId: context.workspaceId,
            workspaceName: context.workspaceName,
            branch: context.branch,
            filePath,
            line: entry.line,
            snippet: safeLineSnippet
          })
        }
      }

      // SEC-002: Private key PEM / OpenSSH / PGP block header
      PRIVATE_KEY_RE.lastIndex = 0
      const pkMatch = PRIVATE_KEY_RE.exec(lineText)
      if (pkMatch) {
        const header = pkMatch[0]
        const id = makeFindingId(
          'SEC-002',
          context.workspaceId,
          filePath,
          `${context.branch || ''}:${entry.line}:${hashEvidence(lineText)}`
        )
        if (!seen.has(id)) {
          seen.add(id)
          findings.push({
            id,
            ruleId: 'SEC-002',
            severity: 'critical',
            category: 'secret',
            title: 'Private key material detected',
            detail: `Added line ${entry.line} contains a private key block header (${header}). Private keys must never be stored in a Git repository.`,
            workspaceId: context.workspaceId,
            workspaceName: context.workspaceName,
            branch: context.branch,
            filePath,
            line: entry.line,
            snippet: `${header} ***REDACTED***`
          })
        }
      }

      // SEC-003: Hardcoded database connection string with credentials
      if (!templateEnv) {
        DB_CONN_RE.lastIndex = 0
        let dbMatch
        while ((dbMatch = DB_CONN_RE.exec(lineText)) !== null) {
          const [, user, password, host] = dbMatch
          if (isSafeDbHost(host) || isSafeDbPassword(password)) {
            continue
          }
          // Non-reversible fingerprint binds user + raw password + host so changing the password re-alerts
          const credDigest = hashEvidence(`${user}:${password}@${host}`)
          const id = makeFindingId(
            'SEC-003',
            context.workspaceId,
            filePath,
            `${context.branch || ''}:${entry.line}:${host}:${credDigest}`
          )
          if (!seen.has(id)) {
            seen.add(id)
            findings.push({
              id,
              ruleId: 'SEC-003',
              severity: 'critical',
              category: 'secret',
              title: 'Hardcoded database connection string with credentials',
              detail: redactAllSecrets(
                `Added line ${entry.line} embeds credentials for remote host "${host}". Move the connection string to environment variables or a secret manager.`
              ),
              workspaceId: context.workspaceId,
              workspaceName: context.workspaceName,
              branch: context.branch,
              filePath,
              line: entry.line,
              snippet: safeLineSnippet
            })
          }
        }
      }
    }
  }

  return findings
}
