import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { isEnvTemplateFile, isSensitiveFile, scanSecrets } from '../worker/scanner/secrets.mjs'

const ctx = {
  workspaceId: 'ws-1',
  workspaceName: 'feature-payments',
  branch: 'feat/payments'
}

function makeDiff(files) {
  return {
    isGitRepo: true,
    files,
    totalFiles: files.length,
    totalAddedLines: files.reduce((n, f) => n + (f.addedLines?.length || 0), 0),
    totalRemovedLines: 0,
    totalChangedLines: files.reduce((n, f) => n + (f.addedLines?.length || 0), 0)
  }
}

describe('secrets scanner (SEC-001 .. SEC-004)', () => {
  it('SEC-001 detects cloud/AI/code platform keys and redacts snippets', () => {
    const awsKey = ['AKIA', 'Z7X9Q2M4N8P3R6T5'].join('')
    const openaiKey = ['sk-proj-', '9aBcDeFgHiJkLmNoPqRsTuVwXyZ123456'].join('')
    const anthropicKey = ['sk-ant-', 'api03-ZxCvBnMaSdFgHjKlQwErTyUiOp9876'].join('')
    const ghToken = ['ghp_', '9mN8bV7cX6zL5kJ4hG3fD2sA1pO0iU9yT8rE'].join('')
    const stripeKey = ['sk_live_', '51N9x8K7j6H5g4F3d2S1a0'].join('')
    const slackToken = ['xoxb-', '918273645512-', '998877665544-', 'aBcDeFgHiJkLmNoPqR'].join('')

    const diff = makeDiff([
      {
        filePath: 'src/config.ts',
        status: 'modified',
        addedLines: [
          { line: 10, content: `const aws = "${awsKey}"`, source: 'unstaged' },
          { line: 11, content: `const oai = "${openaiKey}"`, source: 'unstaged' },
          { line: 12, content: `const ant = "${anthropicKey}"`, source: 'unstaged' },
          { line: 13, content: `const gh = "${ghToken}"`, source: 'unstaged' },
          { line: 14, content: `const st = "${stripeKey}"`, source: 'unstaged' },
          { line: 15, content: `const sl = "${slackToken}"`, source: 'unstaged' }
        ],
        removedLines: [],
        addedCount: 6,
        removedCount: 0
      }
    ])

    const findings = scanSecrets(diff, ctx)
    assert.equal(findings.length, 6)
    for (const f of findings) {
      assert.equal(f.ruleId, 'SEC-001')
      assert.equal(f.severity, 'critical')
      assert.equal(f.category, 'secret')
      assert.match(f.snippet, /\*\*\*REDACTED\*\*\*/)
    }

    // Ensure zero full secret values leak in any finding field
    const serialized = JSON.stringify(findings)
    for (const secret of [awsKey, openaiKey, anthropicKey, ghToken, stripeKey, slackToken]) {
      assert.equal(serialized.includes(secret), false, `Raw secret leaked for ${secret.slice(0, 6)}`)
    }
  })

  it('SEC-001 ignores obvious placeholders and repeated dummy characters', () => {
    const diff = makeDiff([
      {
        filePath: 'src/config.ts',
        status: 'modified',
        addedLines: [
          { line: 1, content: 'const k1 = "sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxx"', source: 'unstaged' },
          { line: 2, content: 'const k2 = "sk-your-api-key-example-placeholder-123"', source: 'unstaged' },
          { line: 3, content: 'const k3 = "ghp_000000000000000000000000000000000000"', source: 'unstaged' },
          { line: 4, content: 'const k4 = "sk-deep-audit-ocr-guard-test"', source: 'unstaged' },
          { line: 5, content: 'const k5 = "sk-proj-mock-provider-9988776655"', source: 'unstaged' }
        ],
        removedLines: [],
        addedCount: 5,
        removedCount: 0
      }
    ])

    const findings = scanSecrets(diff, ctx)
    assert.equal(findings.length, 0)
  })

  it('SEC-002 detects private key headers and redacts output', () => {
    const begin = ['-----BEGIN ', 'RSA PRIVATE KEY-----'].join('')
    const diff = makeDiff([
      {
        filePath: 'scripts/deploy.ts',
        status: 'added',
        addedLines: [{ line: 4, content: `const pem = "${begin}"`, source: 'staged' }],
        removedLines: [],
        addedCount: 1,
        removedCount: 0
      }
    ])

    const findings = scanSecrets(diff, ctx)
    assert.equal(findings.length, 1)
    assert.equal(findings[0].ruleId, 'SEC-002')
    assert.equal(findings[0].severity, 'critical')
    assert.match(findings[0].snippet, /\*\*\*REDACTED\*\*\*/)
  })

  it('SEC-003 detects hardcoded remote DB URIs and ignores localhost/placeholders/.env.example', () => {
    const realPass = 'Tr9#kL2pQx8!mN4v'
    const diff = makeDiff([
      {
        filePath: 'src/db.ts',
        status: 'modified',
        addedLines: [
          { line: 5, content: `const url = "postgres://produser:${realPass}@db.prod-acme.internal:5432/app"`, source: 'unstaged' },
          // Should NOT trigger: localhost
          { line: 6, content: 'const local = "postgres://dev:Tr9#kL2pQx8!mN4v@localhost:5432/app"', source: 'unstaged' },
          // Should NOT trigger: placeholder password
          { line: 7, content: 'const ex = "postgres://user:YOUR_PASSWORD@db.prod-acme.internal:5432/app"', source: 'unstaged' },
          // Should NOT trigger: env interpolation
          { line: 8, content: 'const envUrl = "mongodb+srv://admin:${DB_PASS}@cluster0.acme.net/app"', source: 'unstaged' }
        ],
        removedLines: [],
        addedCount: 4,
        removedCount: 0
      },
      {
        filePath: '.env.example',
        status: 'modified',
        addedLines: [
          { line: 1, content: `DATABASE_URL=postgres://user:${realPass}@db.prod-acme.internal:5432/app`, source: 'unstaged' }
        ],
        removedLines: [],
        addedCount: 1,
        removedCount: 0
      }
    ])

    const findings = scanSecrets(diff, ctx)
    assert.equal(findings.length, 1)
    assert.equal(findings[0].ruleId, 'SEC-003')
    assert.equal(findings[0].filePath, 'src/db.ts')
    assert.equal(findings[0].line, 5)
    assert.equal(findings[0].snippet.includes(realPass), false)
    assert.match(findings[0].snippet, /\*\*\*REDACTED\*\*\*/)
  })

  it('SEC-004 flags .env/.env.local/id_rsa/*.pem/*.key while allowing templates and deletions', () => {
    assert.equal(isEnvTemplateFile('.env.example'), true)
    assert.equal(isEnvTemplateFile('.env.template'), true)
    assert.equal(isEnvTemplateFile('.env.sample'), true)
    assert.equal(isSensitiveFile('.env'), true)
    assert.equal(isSensitiveFile('.env.local'), true)
    assert.equal(isSensitiveFile('.env.production'), true)
    assert.equal(isSensitiveFile('certs/server.pem'), true)
    assert.equal(isSensitiveFile('keys/id_rsa'), true)
    assert.equal(isSensitiveFile('keys/id_rsa.pub'), false)
    assert.equal(isSensitiveFile('.env.example'), false)

    const diff = makeDiff([
      { filePath: '.env.local', status: 'untracked', addedLines: [], removedLines: [], addedCount: 0, removedCount: 0 },
      { filePath: '.env.example', status: 'modified', addedLines: [], removedLines: [], addedCount: 0, removedCount: 0 },
      { filePath: '.env.production', status: 'deleted', addedLines: [], removedLines: [], addedCount: 0, removedCount: 0 },
      { filePath: 'certs/tls.key', status: 'added', addedLines: [], removedLines: [], addedCount: 0, removedCount: 0 }
    ])

    const findings = scanSecrets(diff, ctx)
    assert.equal(findings.length, 2)
    assert.deepEqual(
      findings.map((f) => f.filePath),
      ['.env.local', 'certs/tls.key']
    )
    assert.ok(findings.every((f) => f.ruleId === 'SEC-004' && f.severity === 'critical'))
  })
})
