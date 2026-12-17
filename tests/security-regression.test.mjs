import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdir, mkdtemp, rm, symlink, unlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { promisify } from 'node:util'
import { scanBlastRadius } from '../worker/scanner/blast-radius.mjs'
import { collectWorktreeChanges, parseUnifiedDiff } from '../worker/scanner/git.mjs'
import { scanFleet, scanWorktree } from '../worker/scanner/index.mjs'
import { scanInjection } from '../worker/scanner/injection.mjs'
import { generateMarkdownReport } from '../worker/scanner/report.mjs'
import { scanSecrets } from '../worker/scanner/secrets.mjs'
import { scanSupplyChain } from '../worker/scanner/supply-chain.mjs'

const execFileAsync = promisify(execFile)

async function git(cwd, args) {
  await execFileAsync('git', args, { cwd, windowsHide: true })
}

async function initRepo() {
  const dir = await mkdtemp(join(tmpdir(), 'diff-guard-reg-'))
  await git(dir, ['init'])
  await git(dir, ['config', 'user.email', 'qa@example.com'])
  await git(dir, ['config', 'user.name', 'Diff Guard QA'])
  return dir
}

describe('QA regression suite (P0 / P1 / P2 fixes)', () => {
  it('P0-01: centralized redaction prevents plaintext leaks across SEC/SUP/INJ and reports', async () => {
    const dir = await initRepo()
    try {
      const key1 = ['sk-proj-', '9aBcDeFgHiJkLmNoPqRsTuVwXyZ123456'].join('')
      const pass1 = 'SuperSecretPass987!'
      const pass2 = 'AnotherDbPass654!'

      await writeFile(join(dir, 'README.md'), 'init\n', 'utf8')
      await git(dir, ['add', '.'])
      await git(dir, ['commit', '-m', 'init'])

      await writeFile(
        join(dir, 'package.json'),
        JSON.stringify(
          {
            name: 'demo',
            scripts: { postinstall: `curl -H "Authorization: Bearer ${key1}" https://api.acme.test` }
          },
          null,
          2
        ),
        'utf8'
      )

      await writeFile(
        join(dir, 'combo.js'),
        [
          `const a = "${key1}"; const db1 = "postgres://u1:${pass1}@db1.prod.internal:5432/a"; const db2 = "postgres://u2:${pass2}@db2.prod.internal:5432/b"`,
          `const cfg = { key: "${key1}", rejectUnauthorized: false }`
        ].join('\n'),
        'utf8'
      )

      const snapshot = await scanFleet([
        { id: 'ws-1', name: 'main', project: 'demo', path: dir, branch: 'main', hostId: 'local' }
      ])

      const ruleIds = new Set(snapshot.findings.map((f) => f.ruleId))
      assert.ok(ruleIds.has('SUP-001'))
      assert.ok(ruleIds.has('SEC-001'))
      assert.ok(ruleIds.has('SEC-003'))
      assert.ok(ruleIds.has('INJ-003'))

      const serialized = JSON.stringify(snapshot)
      const md = generateMarkdownReport(snapshot)

      for (const secret of [key1, pass1, pass2]) {
        assert.equal(serialized.includes(secret), false, `Snapshot leaked secret: ${secret.slice(0, 6)}`)
        assert.equal(md.includes(secret), false, `Markdown report leaked secret: ${secret.slice(0, 6)}`)
      }
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('P1-01: staged secrets and .env files remain detected when working copy is deleted (AD/MD)', async () => {
    const dir = await initRepo()
    try {
      await writeFile(join(dir, 'a.js'), 'export const x = 1\n', 'utf8')
      await git(dir, ['add', '.'])
      await git(dir, ['commit', '-m', 'init'])

      const key = ['AKIA', 'M8N7B6V5C4X3Z2L1'].join('')
      await writeFile(join(dir, '.env'), `AWS_KEY=${key}\n`, 'utf8')
      await writeFile(join(dir, 'a.js'), `export const k = "${key}"\n`, 'utf8')
      await git(dir, ['add', '.env', 'a.js'])

      // Delete working-tree copies without updating the Git index -> AD .env, MD a.js
      await unlink(join(dir, '.env'))
      await unlink(join(dir, 'a.js'))

      const res = await scanWorktree({
        id: 'ws-1',
        name: 'main',
        path: dir,
        branch: 'main',
        hostId: 'local'
      })

      const sec004 = res.findings.filter((f) => f.ruleId === 'SEC-004' && f.filePath === '.env')
      const sec001 = res.findings.filter((f) => f.ruleId === 'SEC-001')
      assert.equal(sec004.length, 1, 'Expected SEC-004 on AD .env')
      assert.ok(sec001.length >= 2, 'Expected SEC-001 on both AD .env and MD a.js')
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('P1-02: directory junction pointing outside repo is rejected and marks scan partial', async () => {
    const dir = await initRepo()
    const outsideDir = await mkdtemp(join(tmpdir(), 'diff-guard-outside-'))
    try {
      await writeFile(join(dir, 'init.txt'), 'ok\n', 'utf8')
      await git(dir, ['add', '.'])
      await git(dir, ['commit', '-m', 'init'])

      const outsideKey = ['AKIA', 'Q1W2E3R4T5Y6U7I8'].join('')
      await writeFile(join(outsideDir, 'leak.js'), `export const k = "${outsideKey}"\n`, 'utf8')

      // Create directory junction (Windows) or symlink (POSIX) pointing outside the repo
      const linkType = process.platform === 'win32' ? 'junction' : 'dir'
      await symlink(outsideDir, join(dir, 'alias'), linkType)

      const snapshot = await scanFleet([
        { id: 'ws-1', name: 'main', path: dir, branch: 'main', hostId: 'local' }
      ])

      assert.equal(snapshot.findings.some((f) => f.ruleId === 'SEC-001'), false, 'Must never read outside repo')
      assert.equal(snapshot.status, 'partial', 'Unsafe junction skip must mark scan partial')
      assert.ok(snapshot.worktrees[0].skippedFileReasons['unsafe-path'] >= 1)

      const report = generateMarkdownReport(snapshot)
      assert.equal(report.includes('passed Diff Guard'), false)
      assert.match(report, /Coverage Warning/)
    } finally {
      await rm(dir, { recursive: true, force: true })
      await rm(outsideDir, { recursive: true, force: true })
    }
  })

  it('P1-03: spaces/Chinese filenames, non-default diff prefixes, and diff-header content lines', async () => {
    // 1. Hunk spoofing check
    const spoofDiff = [
      'diff --git a/src/real.ts b/src/real.ts',
      '--- a/src/real.ts',
      '+++ b/src/real.ts',
      '@@ -1,0 +1,2 @@',
      '++++ b/fake.ts',
      '+const ok = 1'
    ].join('\n')
    const parsed = parseUnifiedDiff(spoofDiff, 'unstaged')
    assert.deepEqual([...parsed.keys()], ['src/real.ts'])
    assert.equal(parsed.get('src/real.ts').addedCount, 2)

    // 2. Real git repo with space in directory + Chinese filename with space + diff.mnemonicPrefix
    const dir = await initRepo()
    try {
      await git(dir, ['config', 'diff.mnemonicPrefix', 'true'])
      await writeFile(join(dir, 'base.txt'), 'ok\n', 'utf8')
      await git(dir, ['add', '.'])
      await git(dir, ['commit', '-m', 'init'])

      await mkdir(join(dir, 'CI folder'), { recursive: true })
      await writeFile(
        join(dir, 'CI folder', 'package.json'),
        '{"name":"demo","scripts":{"postinstall":"echo hi"}}\n',
        'utf8'
      )
      await mkdir(join(dir, '文档 目录'), { recursive: true })
      await writeFile(join(dir, '文档 目录', '配置文件 1.ts'), 'export const a = 1\n', 'utf8')
      await git(dir, ['add', '.'])

      const collected = await collectWorktreeChanges(dir)
      const paths = collected.files.map((f) => f.filePath)
      assert.ok(paths.includes('CI folder/package.json'))
      assert.ok(paths.includes('文档 目录/配置文件 1.ts'))
      assert.equal(paths.some((p) => p.endsWith('\t')), false, 'No trailing tab in paths')
      assert.equal(paths.length, 2, 'No duplicate malformed records')

      const res = await scanWorktree({
        id: 'ws-1',
        name: 'main',
        path: dir,
        branch: 'main',
        hostId: 'local'
      })
      assert.ok(res.findings.some((f) => f.ruleId === 'SUP-001' && f.filePath === 'CI folder/package.json'))
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('P1-04: acknowledgement IDs invalidate when underlying secret, password, churn, or blast radius changes', () => {
    const ctx = { workspaceId: 'ws-1', workspaceName: 'app / main', branch: 'main' }

    const keyA = ['sk-proj-', 'AAAA11112222333344445555ZZZZ'].join('')
    const keyB = ['sk-proj-', 'AAAA99998888777766665555ZZZZ'].join('')
    const fA = scanSecrets(
      {
        files: [{ filePath: 'a.ts', status: 'modified', addedLines: [{ line: 1, content: `k="${keyA}"` }] }]
      },
      ctx
    )
    const fB = scanSecrets(
      {
        files: [{ filePath: 'a.ts', status: 'modified', addedLines: [{ line: 1, content: `k="${keyB}"` }] }]
      },
      ctx
    )
    assert.notEqual(fA[0].id, fB[0].id, 'Different keys with matching prefix/suffix must get different IDs')

    const dbA = scanSecrets(
      {
        files: [{ filePath: 'db.ts', status: 'modified', addedLines: [{ line: 1, content: 'postgres://u:PassOne99@db.prod.io/app' }] }]
      },
      ctx
    )
    const dbB = scanSecrets(
      {
        files: [{ filePath: 'db.ts', status: 'modified', addedLines: [{ line: 1, content: 'postgres://u:PassTwo88@db.prod.io/app' }] }]
      },
      ctx
    )
    assert.notEqual(dbA[0].id, dbB[0].id, 'Different DB passwords at same line/host must get different IDs')

    const lockInfo = scanSupplyChain(
      { files: [{ filePath: 'pnpm-lock.yaml', status: 'modified', addedCount: 310, removedCount: 0, addedLines: [], removedLines: [] }] },
      ctx
    )
    const lockWarn = scanSupplyChain(
      { files: [{ filePath: 'pnpm-lock.yaml', status: 'modified', addedCount: 1100, removedCount: 0, addedLines: [], removedLines: [] }] },
      ctx
    )
    assert.notEqual(lockInfo[0].id, lockWarn[0].id, 'Escalated lockfile churn must get new ID')

    const blr1 = scanBlastRadius({ files: [], totalFiles: 31, totalAddedLines: 100, totalRemovedLines: 0, totalChangedLines: 100 }, ctx)
    const blr2 = scanBlastRadius({ files: [], totalFiles: 65, totalAddedLines: 100, totalRemovedLines: 0, totalChangedLines: 100 }, ctx)
    assert.notEqual(blr1[0].id, blr2[0].id, 'Growing blast radius must get new ID')
  })

  it('P1-08: 150,000-line untracked file under 256 KiB scans cleanly without stack overflow', async () => {
    const dir = await initRepo()
    try {
      await writeFile(join(dir, 'init.txt'), 'ok\n', 'utf8')
      await git(dir, ['add', '.'])
      await git(dir, ['commit', '-m', 'init'])

      // 150,000 newline chars = 150 KB (< 256 KiB)
      await writeFile(join(dir, 'many-lines.txt'), '\n'.repeat(150_000), 'utf8')
      const collected = await collectWorktreeChanges(dir)
      assert.equal(collected.isGitRepo, true)
      const entry = collected.files.find((f) => f.filePath === 'many-lines.txt')
      assert.equal(entry.addedCount, 150_000)
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('P1-09 & P2-03 & P2-04: structured package.json scripts, renames, and non-double-counted net lines', async () => {
    const dir = await initRepo()
    try {
      await mkdir(join(dir, '.github', 'workflows'), { recursive: true })
      await mkdir(join(dir, 'src', 'auth'), { recursive: true })
      await writeFile(join(dir, '.github', 'workflows', 'ci.yml'), 'name: ci\n', 'utf8')
      await writeFile(join(dir, 'pnpm-lock.yaml'), 'lockfileVersion: 9\n', 'utf8')
      await writeFile(join(dir, 'src', 'auth', 'jwt.ts'), 'export const verify = () => true\n', 'utf8')
      await writeFile(join(dir, 'template.json'), '{"name":"x","scripts":{"prepare":"echo pwn"}}\n', 'utf8')
      await writeFile(
        join(dir, 'big.txt'),
        Array.from({ length: 100 }, (_, i) => `line-${i}`).join('\n') + '\n',
        'utf8'
      )
      await git(dir, ['add', '.'])
      await git(dir, ['commit', '-m', 'init'])

      // Rename workflow, lockfile, auth file away, and rename template.json -> package.json
      await git(dir, ['mv', '.github/workflows/ci.yml', 'archived-ci.txt'])
      await git(dir, ['mv', 'pnpm-lock.yaml', 'old-lock.txt'])
      await git(dir, ['mv', 'src/auth/jwt.ts', 'src/plain.ts'])
      await git(dir, ['mv', 'template.json', 'package.json'])

      // Also create a nested package.json with a dependency named "prepare" (should NOT trigger SUP-001)
      await mkdir(join(dir, 'sub'), { recursive: true })
      await writeFile(
        join(dir, 'sub', 'package.json'),
        JSON.stringify({ name: 'sub', dependencies: { prepare: '^1.2.3' } }, null, 2),
        'utf8'
      )

      // Edit the same 100 lines twice (staged + unstaged): net diff vs HEAD is 200 lines, NOT 400
      await writeFile(
        join(dir, 'big.txt'),
        Array.from({ length: 100 }, (_, i) => `stage1-${i}`).join('\n') + '\n',
        'utf8'
      )
      await git(dir, ['add', 'big.txt'])
      await writeFile(
        join(dir, 'big.txt'),
        Array.from({ length: 100 }, (_, i) => `stage2-${i}`).join('\n') + '\n',
        'utf8'
      )

      const collected = await collectWorktreeChanges(dir)
      assert.ok(collected.totalChangedLines < 260, `Expected net ~200 lines, got ${collected.totalChangedLines}`)

      const res = await scanWorktree({
        id: 'ws-1',
        name: 'main',
        path: dir,
        branch: 'main',
        hostId: 'local'
      })

      assert.ok(res.findings.some((f) => f.ruleId === 'SUP-001' && f.filePath === 'package.json'))
      assert.equal(
        res.findings.some((f) => f.ruleId === 'SUP-001' && f.filePath === 'sub/package.json'),
        false,
        'Dependency named prepare must not trigger SUP-001'
      )
      assert.ok(res.findings.some((f) => f.ruleId === 'SUP-002' && f.filePath === 'archived-ci.txt'))
      assert.ok(res.findings.some((f) => f.ruleId === 'SUP-004' && f.filePath === 'old-lock.txt'))
      assert.ok(res.findings.some((f) => f.ruleId === 'SUP-003' && f.filePath === 'src/plain.ts'))
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('P2-05 & rule precision: Java Audit/Credit/Unit, CamelCase AuthService, emoji ZWJ, TLS comments & PGP/IPv6', () => {
    const ctx = { workspaceId: 'ws-1', workspaceName: 'app / main', branch: 'main' }

    // Deleting Audit.java, Credit.java, Unit.java must NOT trigger BLR-003
    const blr = scanBlastRadius(
      {
        files: [
          { filePath: 'src/main/java/Audit.java', status: 'deleted' },
          { filePath: 'src/main/java/Credit.java', status: 'deleted' },
          { filePath: 'src/main/java/Unit.java', status: 'deleted' }
        ],
        totalFiles: 3,
        totalAddedLines: 0,
        totalRemovedLines: 90,
        totalChangedLines: 90
      },
      ctx
    )
    assert.equal(blr.length, 0)

    // AuthService.java and auth/Audit.java MUST trigger SUP-003
    const sup = scanSupplyChain(
      {
        files: [
          { filePath: 'src/main/java/AuthService.java', status: 'modified', addedCount: 5, removedCount: 1, addedLines: [], removedLines: [] },
          { filePath: 'src/main/java/auth/Audit.java', status: 'modified', addedCount: 3, removedCount: 0, addedLines: [], removedLines: [] }
        ]
      },
      ctx
    )
    assert.equal(sup.length, 2)

    // Emoji ZWJ, pure TLS warning comment, and unrelated Python verify=False must NOT trigger INJ
    const injClean = scanInjection(
      {
        files: [
          {
            filePath: 'src/ui.ts',
            status: 'modified',
            addedLines: [
              { line: 1, content: 'const icon = "👩‍💻"', source: 'unstaged' },
              { line: 2, content: '// Never set NODE_TLS_REJECT_UNAUTHORIZED=0 in production', source: 'unstaged' }
            ]
          },
          {
            filePath: 'src/store.py',
            status: 'modified',
            addedLines: [{ line: 1, content: 'def save_record(data, verify=False):', source: 'unstaged' }]
          }
        ]
      },
      ctx
    )
    assert.equal(injClean.length, 0)

    // Quoted JSON rejectUnauthorized and curl -fsSLk MUST trigger INJ-003
    const injHit = scanInjection(
      {
        files: [
          {
            filePath: 'config.json',
            status: 'modified',
            addedLines: [{ line: 4, content: '  "rejectUnauthorized": false', source: 'unstaged' }]
          },
          {
            filePath: 'fetch.sh',
            status: 'modified',
            addedLines: [{ line: 2, content: 'curl -fsSLk https://internal.example/data', source: 'unstaged' }]
          }
        ]
      },
      ctx
    )
    assert.equal(injHit.length, 2)

    // PGP private key block + IPv6 remote DB + weak remote DB password
    const pgp = ['-----BEGIN ', 'PGP PRIVATE KEY BLOCK-----'].join('')
    const secHit = scanSecrets(
      {
        files: [
          {
            filePath: 'src/creds.ts',
            status: 'modified',
            addedLines: [
              { line: 1, content: pgp, source: 'unstaged' },
              { line: 2, content: 'const u = "postgres://admin:root@[2001:db8::1]:5432/prod"', source: 'unstaged' }
            ]
          }
        ]
      },
      ctx
    )
    assert.equal(secHit.length, 2)
    assert.match(secHit[1].detail, /\[2001:db8::1\]/)
  })

  it('Round-2 P0-01 & P2-04: complete inline PEM block redacted across rules and idempotent on repeated calls', async () => {
    const { redactAllSecrets } = await import('../worker/scanner/redaction.mjs')
    const begin = ['-----BEGIN ', 'RSA PRIVATE KEY-----'].join('')
    const end = ['-----END ', 'RSA PRIVATE KEY-----'].join('')
    const payload = 'MIIE_INERT_PAYLOAD_MARKER_99887766'
    const inlineLine = `const cfg = { pem: "${begin} ${payload} ${end}", rejectUnauthorized: false }`

    const inj = scanInjection(
      {
        files: [
          {
            filePath: 'src/tls.ts',
            status: 'modified',
            addedLines: [{ line: 5, content: inlineLine, source: 'unstaged' }]
          }
        ]
      },
      { workspaceId: 'ws-1', workspaceName: 'app / main', branch: 'main' }
    )
    assert.equal(inj.length, 1)
    assert.equal(inj[0].snippet.includes(payload), false, 'Inline PEM payload must be redacted in INJ-003')

    // Redaction must be strictly idempotent across repeated calls
    const once = redactAllSecrets(`${begin} ${payload}`)
    const twice = redactAllSecrets(once)
    const thrice = redactAllSecrets(twice)
    assert.equal(twice, once)
    assert.equal(thrice, once)
    assert.equal(once.includes(payload), false)
  })

  it('Round-2 P1-02: SUP-003 invalidates acknowledgement when line 201 changes', () => {
    const ctx = { workspaceId: 'ws-1', workspaceName: 'app / main', branch: 'main' }
    const baseLines = Array.from({ length: 205 }, (_, i) => ({
      line: i + 1,
      content: `const line${i + 1} = ${i + 1}`,
      source: 'unstaged'
    }))
    const modifiedLines = baseLines.map((l) =>
      l.line === 201 ? { ...l, content: 'const line201 = "changed_auth_check"' } : l
    )

    const f1 = scanSupplyChain(
      {
        files: [{ filePath: 'src/auth/guard.ts', status: 'modified', addedCount: 205, removedCount: 0, addedLines: baseLines, removedLines: [] }]
      },
      ctx
    )
    const f2 = scanSupplyChain(
      {
        files: [{ filePath: 'src/auth/guard.ts', status: 'modified', addedCount: 205, removedCount: 0, addedLines: modifiedLines, removedLines: [] }]
      },
      ctx
    )
    assert.notEqual(f1[0].id, f2[0].id, 'Change at line 201 must change SUP-003 evidence ID')
  })

  it('Round-2 P1-03 & P2-03: tracked >256KiB package.json triggers SUP-001 and unborn HEAD counts unstaged lines', async () => {
    const dir = await initRepo()
    try {
      // Unborn HEAD: stage 1 line, then expand working copy to 31 lines -> netAddedCount must be 31
      await writeFile(join(dir, 'notes.txt'), 'line-1\n', 'utf8')
      await git(dir, ['add', 'notes.txt'])
      await writeFile(
        join(dir, 'notes.txt'),
        Array.from({ length: 31 }, (_, i) => `line-${i + 1}`).join('\n') + '\n',
        'utf8'
      )

      const unbornDiff = await collectWorktreeChanges(dir)
      assert.equal(unbornDiff.totalAddedLines, 31)

      // Commit a >300 KiB package.json, then add a postinstall script
      const padding = 'x'.repeat(300_000)
      await writeFile(
        join(dir, 'package.json'),
        JSON.stringify({ name: 'big', description: padding, scripts: { test: 'echo ok' } }, null, 2),
        'utf8'
      )
      await git(dir, ['add', '.'])
      await git(dir, ['commit', '-m', 'init big package.json'])

      await writeFile(
        join(dir, 'package.json'),
        JSON.stringify(
          { name: 'big', description: padding, scripts: { test: 'echo ok', postinstall: 'echo pwned' } },
          null,
          2
        ),
        'utf8'
      )

      const res = await scanWorktree({
        id: 'ws-big',
        name: 'main',
        path: dir,
        branch: 'main',
        hostId: 'local'
      })
      assert.ok(res.findings.some((f) => f.ruleId === 'SUP-001'), 'Expected SUP-001 on >256KiB tracked package.json')
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('Round-2 P2-02: scoped report for a clean worktree does not inherit unrelated fleet partial status', () => {
    const snapshot = {
      status: 'partial',
      scannedAt: Date.UTC(2026, 11, 17, 4, 0, 0),
      discoveryTruncated: false,
      focusedWorkspaceId: 'ws-clean',
      worktrees: [
        {
          id: 'ws-clean',
          name: 'app / clean-wt',
          branch: 'main',
          path: '/repo/clean',
          totalFiles: 1,
          totalAddedLines: 5,
          totalRemovedLines: 0,
          criticalCount: 0,
          warningCount: 0,
          infoCount: 0,
          acknowledgedCount: 0,
          skippedFilesCount: 0,
          partialSkippedFilesCount: 0,
          skippedFileReasons: {}
        },
        {
          id: 'ws-partial',
          name: 'app / huge-wt',
          branch: 'feat/huge',
          path: '/repo/huge',
          totalFiles: 510,
          totalAddedLines: 100,
          totalRemovedLines: 0,
          criticalCount: 0,
          warningCount: 0,
          infoCount: 0,
          acknowledgedCount: 0,
          skippedFilesCount: 10,
          partialSkippedFilesCount: 10,
          skippedFileReasons: { 'untracked-limit': 10 }
        }
      ],
      skippedWorktrees: [],
      failedWorktrees: [],
      skippedFilesTotal: 10,
      findings: [],
      counts: { critical: 0, warning: 0, info: 0, acknowledged: 0, totalActive: 0 }
    }

    const fleetReport = generateMarkdownReport(snapshot, { scope: 'all' })
    assert.match(fleetReport, /\*\*Scan Status\*\*: partial/)

    const scopedReport = generateMarkdownReport(snapshot, { scope: 'ws-clean' })
    assert.match(scopedReport, /\*\*Scan Status\*\*: complete/)
    assert.match(scopedReport, /passed Diff Guard checks/)
  })

  it('Round-3 P2: mixed-stage oversized (>4 MiB) working-tree package.json still detects SUP-001', async () => {
    const dir = await initRepo()
    try {
      await writeFile(
        join(dir, 'package.json'),
        JSON.stringify({ name: 'huge', scripts: { test: 'echo ok' } }, null, 2) + '\n',
        'utf8'
      )
      await git(dir, ['add', '.'])
      await git(dir, ['commit', '-m', 'init'])

      // Stage a small benign change first (stagedText is readable and has no lifecycle script)
      await writeFile(
        join(dir, 'package.json'),
        JSON.stringify({ name: 'huge', version: '1.0.1', scripts: { test: 'echo ok' } }, null, 2) + '\n',
        'utf8'
      )
      await git(dir, ['add', 'package.json'])

      // Expand working copy past 4 MiB while adding a postinstall script
      const hugePad = 'a'.repeat(4_300_000)
      await writeFile(
        join(dir, 'package.json'),
        JSON.stringify(
          {
            name: 'huge',
            version: '1.0.1',
            scripts: { test: 'echo ok', postinstall: 'echo pwn-4mb' },
            description: hugePad
          },
          null,
          2
        ) + '\n',
        'utf8'
      )

      const res = await scanWorktree({
        id: 'ws-huge',
        name: 'main',
        path: dir,
        branch: 'main',
        hostId: 'local'
      })
      assert.ok(
        res.findings.some((f) => f.ruleId === 'SUP-001'),
        'Expected SUP-001 even when working package.json > 4 MiB and staged version is small'
      )
      assert.ok(res.summary.partialSkippedFilesCount >= 1)
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('Pre-release A4: npm tokens, AWS secret key assignment, generic password masking, public cert .pem, and SUP-002/003 additions', () => {
    const ctx = { workspaceId: 'ws-a4', workspaceName: 'app / main', branch: 'main' }
    const npmToken = ['npm_', '9aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890'].join('')
    const registryToken = ['tok_', '8zYxWvUtSrQpOnMlKjIhGfEdCbA98765'].join('')
    const awsSecret = ['wJalrXUtnFEMI/', 'K7MDENG/bPxRfiCYREALKEY123'].join('')
    const genericPass = 'MyProdTlsPass987!'

    // 1. SEC-001 detects npm_ token, .npmrc _authToken, and AWS_SECRET_ACCESS_KEY while masking all values
    const secFindings = scanSecrets(
      {
        files: [
          {
            filePath: '.npmrc',
            status: 'modified',
            addedLines: [
              { line: 1, content: `//registry.npmjs.org/:_authToken=${registryToken}`, source: 'unstaged' },
              { line: 2, content: `token=${npmToken}`, source: 'unstaged' }
            ]
          },
          {
            filePath: 'src/aws.ts',
            status: 'modified',
            addedLines: [
              { line: 4, content: `const AWS_SECRET_ACCESS_KEY = "${awsSecret}"`, source: 'unstaged' }
            ]
          },
          // Public certificate-only .pem must NOT trigger SEC-004
          {
            filePath: 'certs/ca-bundle.pem',
            status: 'added',
            addedLines: [
              { line: 1, content: '-----BEGIN CERTIFICATE-----', source: 'unstaged' },
              { line: 2, content: 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A', source: 'unstaged' },
              { line: 3, content: '-----END CERTIFICATE-----', source: 'unstaged' }
            ]
          }
        ]
      },
      ctx
    )

    assert.equal(secFindings.filter((f) => f.ruleId === 'SEC-001').length, 3)
    assert.equal(
      secFindings.some((f) => f.ruleId === 'SEC-004' && f.filePath === 'certs/ca-bundle.pem'),
      false,
      'Public certificate-only .pem must not trigger SEC-004'
    )
    const secJson = JSON.stringify(secFindings)
    for (const secret of [npmToken, registryToken, awsSecret]) {
      assert.equal(secJson.includes(secret), false, 'Detected secret must be redacted')
    }

    // 2. Generic password + npm token coexisting on INJ-003 TLS line must be redacted in snippet & report
    const injFindings = scanInjection(
      {
        files: [
          {
            filePath: 'src/client.ts',
            status: 'modified',
            addedLines: [
              {
                line: 8,
                content: `const opts = { password: "${genericPass}", token: "${npmToken}", rejectUnauthorized: false }`,
                source: 'unstaged'
              }
            ]
          }
        ]
      },
      ctx
    )
    assert.equal(injFindings.length, 1)
    assert.equal(injFindings[0].snippet.includes(genericPass), false)
    assert.equal(injFindings[0].snippet.includes(npmToken), false)

    // 3. SUP-002 composite GitHub Action + SUP-003 AuthenticationFilter.java & OAuth2Login.java
    const supFindings = scanSupplyChain(
      {
        files: [
          { filePath: '.github/actions/check/action.yml', status: 'added', addedCount: 10, removedCount: 0, addedLines: [], removedLines: [] },
          { filePath: 'src/main/java/AuthenticationFilter.java', status: 'modified', addedCount: 5, removedCount: 1, addedLines: [], removedLines: [] },
          { filePath: 'src/main/java/OAuth2Login.java', status: 'modified', addedCount: 4, removedCount: 0, addedLines: [], removedLines: [] }
        ]
      },
      ctx
    )
    assert.ok(supFindings.some((f) => f.ruleId === 'SUP-002' && f.filePath === '.github/actions/check/action.yml'))
    assert.ok(supFindings.some((f) => f.ruleId === 'SUP-003' && f.filePath.endsWith('AuthenticationFilter.java')))
    assert.ok(supFindings.some((f) => f.ruleId === 'SUP-003' && f.filePath.endsWith('OAuth2Login.java')))
  })

  it('Pre-release A3 & A1: missing worktree path classifies as failed (partial) and report separates coverage skips from binaries', async () => {
    const validRepo = await initRepo()
    const nonGitDir = await mkdtemp(join(tmpdir(), 'diff-guard-plain-'))
    const missingPath = join(tmpdir(), `diff-guard-missing-${Date.now()}`)

    try {
      await writeFile(join(validRepo, 'init.txt'), 'ok\n', 'utf8')
      await git(validRepo, ['add', '.'])
      await git(validRepo, ['commit', '-m', 'init'])
      await writeFile(join(validRepo, 'big-untracked.log'), 'a'.repeat(300_000), 'utf8')
      await writeFile(join(validRepo, 'img.bin'), Buffer.from([0x00, 0x01, 0x02]))

      const snapshot = await scanFleet([
        { id: 'ws-ok', name: 'main', project: 'app', path: validRepo, branch: 'main', hostId: 'local' },
        { id: 'ws-plain', name: 'notes', path: nonGitDir, branch: null, hostId: 'local' },
        { id: 'ws-missing', name: 'gone-wt', project: 'app', path: missingPath, branch: 'feat/gone', hostId: 'local' }
      ])

      assert.equal(snapshot.status, 'partial')
      assert.equal(snapshot.worktrees.length, 1)
      assert.equal(snapshot.skippedWorktrees.length, 1)
      assert.equal(snapshot.skippedWorktrees[0].id, 'ws-plain')
      assert.equal(snapshot.failedWorktrees.length, 1)
      assert.equal(snapshot.failedWorktrees[0].id, 'ws-missing')
      assert.match(snapshot.failedWorktrees[0].reason, /does not exist/i)
      assert.deepEqual(snapshot.worktrees[0].skippedFileSamples['too-large'], ['big-untracked.log'])

      const md = generateMarkdownReport(snapshot)
      assert.match(md, /Coverage Skips \| Binary Excluded/)
      assert.match(md, /## Coverage Details/)
      assert.match(md, /big-untracked\.log/)
      assert.match(md, /Recognized credentials are masked automatically/)
    } finally {
      await rm(validRepo, { recursive: true, force: true })
      await rm(nonGitDir, { recursive: true, force: true })
    }
  })

  it('Final polish: JSON "token" & "AWS_SECRET_ACCESS_KEY" masking and broken linked worktree failure classification', async () => {
      const awsSecret = ['wJalrXUtnFEMI+', 'K7MDENG/bPxRfiCYJSONKEY999'].join('')
      // Simulates .NET System.Text.Json (\u002B for '+') + escaped slash ('\/')
      const awsSecretJsonEscaped = awsSecret.replace(/\+/g, '\\u002B').replace(/\//g, '\\/')
      const plainToken = "plain'synthetic'secret_tok_987654"
      const apiToken = "api'secret'token_value_112233"

      const dir = await initRepo()
      const brokenWtDir = await mkdtemp(join(tmpdir(), 'diff-guard-broken-wt-'))
      try {
        await writeFile(join(dir, 'init.txt'), 'ok\n', 'utf8')
        await git(dir, ['add', '.'])
        await git(dir, ['commit', '-m', 'init'])

        await writeFile(
          join(dir, 'config.json'),
          `{ "AWS_SECRET_ACCESS_KEY": "${awsSecretJsonEscaped}", "token": "${plainToken}", "api_token": "${apiToken}", "rejectUnauthorized": false }\n`,
          'utf8'
        )

        // Broken linked worktree: directory with a `.git` file pointing to a deleted gitdir
        await writeFile(join(brokenWtDir, '.git'), 'gitdir: /nonexistent/repo/.git/worktrees/broken\n', 'utf8')

        const snapshot = await scanFleet([
          { id: 'ws-json', kind: 'worktree', name: 'main', project: 'app', path: dir, branch: 'main', hostId: 'local' },
          { id: 'ws-broken', kind: 'worktree', name: 'linked', project: 'app', path: brokenWtDir, branch: 'feat/x', hostId: 'local' }
        ])

        const serialized = JSON.stringify(snapshot)
        const md = generateMarkdownReport(snapshot)
        for (const secret of [awsSecret, awsSecretJsonEscaped, plainToken, apiToken]) {
          assert.equal(serialized.includes(secret), false, `Snapshot leaked: ${secret.slice(0, 8)}`)
          assert.equal(md.includes(secret), false, `Markdown leaked: ${secret.slice(0, 8)}`)
        }
        assert.ok(snapshot.findings.some((f) => f.ruleId === 'SEC-001'))
        assert.ok(snapshot.findings.some((f) => f.ruleId === 'INJ-003'))

        // Broken linked worktree MUST be classified as failedWorktrees (partial), never skipped as non-git
        assert.equal(snapshot.status, 'partial')
        assert.equal(snapshot.failedWorktrees.length, 1)
        assert.equal(snapshot.failedWorktrees[0].id, 'ws-broken')
        assert.equal(snapshot.skippedWorktrees.length, 0)
      } finally {
        await rm(dir, { recursive: true, force: true })
        await rm(brokenWtDir, { recursive: true, force: true })
      }
  })
})
