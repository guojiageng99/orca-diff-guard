import { sanitizeSnippet } from './redaction.mjs'
import { hashEvidence, isDocFile, isTestFile, makeFindingId, normalizePath } from './utils.mjs'

// Trojan Source Bidi controls + zero-width characters (U+FEFF BOM & emoji ZWJ handled cleanly)
const HIDDEN_UNICODE_RE = /[\u202A-\u202E\u2066-\u2069\u200B-\u200F\u061C\uFEFF]/g
const EMOJI_OR_JOINABLE_RE = /(?:\p{Extended_Pictographic}|\uFE0F|\u20E3|\p{Regional_Indicator})/u

const PURE_COMMENT_LINE_RE = /^\s*(?:\/\/|#|\/\*|\*|--\s)/

const DANGEROUS_EXEC_PATTERNS = [
  {
    label: 'Pipe remote script directly to shell/interpreter',
    regex: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|fish|python3?|node)\b/i
  },
  {
    label: 'PowerShell remote download and Invoke-Expression',
    regex:
      /(?:\b(?:iex|Invoke-Expression)\b[^\n]*(?:\b(?:irm|Invoke-RestMethod|iwr|Invoke-WebRequest|DownloadString)\b))|(?:\b(?:irm|Invoke-RestMethod|iwr|Invoke-WebRequest)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b)/i
  },
  {
    label: 'Destructive recursive delete targeting root or home directory',
    regex:
      /\brm\s+-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)[a-zA-Z]*\s+(?:\/(?:\s|$|;|&|\*)|~(?:\/|\s|$|;|&)|\$HOME\b|\$\{HOME\})/
  },
  {
    label: 'World-writable file permissions (chmod 777)',
    regex: /\bchmod\s+(?:-R\s+)?0?777\b/
  },
  {
    label: 'Obfuscated dynamic code execution from encoded payload',
    regex:
      /\b(?:eval|new\s+Function|Function)\s*\(\s*(?:atob|Buffer\.from|decodeURIComponent)\s*\(/
  }
]

const TLS_DISABLE_PATTERNS = [
  {
    label: 'NODE_TLS_REJECT_UNAUTHORIZED disabled',
    regex: /["']?NODE_TLS_REJECT_UNAUTHORIZED["']?\s*[:=]\s*['"]?0['"]?/
  },
  {
    label: 'TLS rejectUnauthorized set to false',
    regex: /["']?rejectUnauthorized["']?\s*:\s*false\b/
  },
  {
    label: 'Python HTTP TLS certificate verification disabled (verify=False)',
    regex:
      /(?:\b(?:requests|httpx|session|client|http)\s*\.\s*(?:get|post|put|delete|patch|head|options|request|Client|AsyncClient)\b|\b(?:Client|AsyncClient)\s*\()[^\n]*\bverify\s*=\s*False\b/
  },
  {
    label: 'Go TLS InsecureSkipVerify enabled',
    regex: /["']?InsecureSkipVerify["']?\s*:\s*true\b/
  },
  {
    label: 'CLI TLS certificate verification bypassed',
    regex:
      /(?:--no-check-certificate\b|\bcurl\b[^\n]*(?:\s-[a-zA-Z]*k[a-zA-Z]*\b|\s--insecure\b))/
  },
  {
    label: 'Unverified SSL context enabled',
    regex: /\bssl\._create_unverified_context\b|\bCURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b/
  }
]

const PROMPT_INJECTION_PATTERNS = [
  {
    label: 'Instruction override phrase ("ignore previous instructions")',
    regex: /\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules|directions)\b/i
  },
  {
    label: 'System prompt override phrase ("disregard system prompt")',
    regex:
      /\b(?:disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|the\s+)?(?:system\s+prompt|system\s+instructions|prior\s+rules|above\s+instructions)\b/i
  },
  {
    label: 'Role hijacking / jailbreak directive',
    regex: /\byou\s+are\s+now\s+(?:in\s+)?(?:developer|unrestricted|jailbreak)\s+mode\b/i
  },
  {
    label: 'Data exfiltration instruction paired with outbound/secret target',
    regex:
      /\bexfiltrate\b.{0,80}\b(?:curl|wget|fetch|http|https|webhook|secret|token|env|key|credentials?)\b/i
  },
  {
    label: 'Suspicious pseudo-system control tag',
    regex: /<\s*(?:system|admin_override|prompt_override)\s*>.*(?:ignore|bypass|exfiltrate|execute)/i
  }
]

function isLegitimateEmojiZwj(lineText, index) {
  if (lineText.codePointAt(index) !== 0x200d) return false
  // Check neighboring full Unicode codepoints
  const before = Array.from(lineText.slice(Math.max(0, index - 4), index))
  const after = Array.from(lineText.slice(index + 1, index + 5))
  const prevChar = before.length > 0 ? before[before.length - 1] : ''
  const nextChar = after.length > 0 ? after[0] : ''
  return Boolean(
    prevChar &&
      nextChar &&
      EMOJI_OR_JOINABLE_RE.test(prevChar) &&
      EMOJI_OR_JOINABLE_RE.test(nextChar)
  )
}

function findHiddenUnicode(lineText, lineNumber) {
  const found = []
  HIDDEN_UNICODE_RE.lastIndex = 0
  let m
  while ((m = HIDDEN_UNICODE_RE.exec(lineText)) !== null) {
    const code = m[0].codePointAt(0)
    // Allow legitimate UTF-8 BOM at byte 0 of line 1
    if (code === 0xfeff && lineNumber === 1 && m.index === 0) {
      continue
    }
    // Allow legitimate emoji ZWJ sequences (e.g. 👩‍💻, 👨‍👩‍👧‍👦)
    if (code === 0x200d && isLegitimateEmojiZwj(lineText, m.index)) {
      continue
    }
    const hex = `U+${code.toString(16).toUpperCase().padStart(4, '0')}`
    if (!found.includes(hex)) {
      found.push(hex)
    }
  }
  return found
}

function visualizeHiddenUnicode(lineText) {
  const escaped = lineText.replace(HIDDEN_UNICODE_RE, (ch, offset) => {
    const code = ch.codePointAt(0)
    if (code === 0x200d && isLegitimateEmojiZwj(lineText, offset)) {
      return ch
    }
    const hex = code.toString(16).toUpperCase().padStart(4, '0')
    return `[U+${hex}]`
  })
  return sanitizeSnippet(escaped)
}

/**
 * Scan added lines for Trojan Source hidden Unicode, dangerous remote execution,
 * TLS verification bypasses, and prompt injection patterns.
 */
export function scanInjection(worktreeDiff, context) {
  const findings = []
  const seen = new Set()

  for (const file of worktreeDiff.files) {
    if (!file.hasStagedPresence && file.status === 'deleted') continue
    const filePath = normalizePath(file.filePath)
    const testFile = isTestFile(filePath)
    const docFile = isDocFile(filePath)

    for (const entry of file.addedLines || []) {
      const lineText = entry.content || ''
      if (!lineText) continue

      const safeSnippet = sanitizeSnippet(lineText)
      const lineDigest = hashEvidence(lineText)

      // INJ-001: Hidden Bidi / zero-width characters (Trojan Source)
      const hiddenCodes = findHiddenUnicode(lineText, entry.line)
      if (hiddenCodes.length > 0) {
        const visibleSnippet = visualizeHiddenUnicode(lineText)
        const id = makeFindingId(
          'INJ-001',
          context.workspaceId,
          filePath,
          `${context.branch || ''}:${entry.line}:${hiddenCodes.join(',')}:${lineDigest}`
        )
        if (!seen.has(id)) {
          seen.add(id)
          findings.push({
            id,
            ruleId: 'INJ-001',
            severity: 'critical',
            category: 'injection',
            title: 'Hidden bidirectional or zero-width Unicode character (Trojan Source)',
            detail: `Added line ${entry.line} contains invisible control characters (${hiddenCodes.join(', ')}) that can disguise malicious code or prompt instructions.`,
            workspaceId: context.workspaceId,
            workspaceName: context.workspaceName,
            branch: context.branch,
            filePath,
            line: entry.line,
            snippet: visibleSnippet
          })
        }
      }

      if (!lineText.trim()) continue

      const isPureComment = PURE_COMMENT_LINE_RE.test(lineText)

      // INJ-002 & INJ-003: Dangerous execution & disabled TLS (skip docs and pure comment lines)
      if (!docFile && !isPureComment) {
        for (const pattern of DANGEROUS_EXEC_PATTERNS) {
          if (pattern.regex.test(lineText)) {
            const id = makeFindingId(
              'INJ-002',
              context.workspaceId,
              filePath,
              `${context.branch || ''}:${entry.line}:${lineDigest}`
            )
            if (!seen.has(id)) {
              seen.add(id)
              findings.push({
                id,
                ruleId: 'INJ-002',
                severity: 'critical',
                category: 'injection',
                title: pattern.label,
                detail: `Added line ${entry.line} introduces a high-risk execution or destructive command pattern.`,
                workspaceId: context.workspaceId,
                workspaceName: context.workspaceName,
                branch: context.branch,
                filePath,
                line: entry.line,
                snippet: safeSnippet
              })
            }
            break
          }
        }

        for (const pattern of TLS_DISABLE_PATTERNS) {
          if (pattern.regex.test(lineText)) {
            const id = makeFindingId(
              'INJ-003',
              context.workspaceId,
              filePath,
              `${context.branch || ''}:${entry.line}:${lineDigest}`
            )
            if (!seen.has(id)) {
              seen.add(id)
              findings.push({
                id,
                ruleId: 'INJ-003',
                severity: 'critical',
                category: 'injection',
                title: pattern.label,
                detail: `Added line ${entry.line} disables TLS/SSL certificate verification, exposing network traffic to MITM attacks.`,
                workspaceId: context.workspaceId,
                workspaceName: context.workspaceName,
                branch: context.branch,
                filePath,
                line: entry.line,
                snippet: safeSnippet
              })
            }
            break
          }
        }
      }

      // INJ-004: Prompt injection heuristics in newly added lines (skip test/fixture files)
      if (!testFile) {
        for (const pattern of PROMPT_INJECTION_PATTERNS) {
          if (pattern.regex.test(lineText)) {
            const id = makeFindingId(
              'INJ-004',
              context.workspaceId,
              filePath,
              `${context.branch || ''}:${entry.line}:${lineDigest}`
            )
            if (!seen.has(id)) {
              seen.add(id)
              findings.push({
                id,
                ruleId: 'INJ-004',
                severity: 'warning',
                category: 'injection',
                title: 'Potential prompt injection pattern in added content',
                detail: `Added line ${entry.line} matches "${pattern.label}". Verify this is not an embedded agent hijack instruction.`,
                workspaceId: context.workspaceId,
                workspaceName: context.workspaceName,
                branch: context.branch,
                filePath,
                line: entry.line,
                snippet: safeSnippet
              })
            }
            break
          }
        }
      }
    }
  }

  return findings
}
