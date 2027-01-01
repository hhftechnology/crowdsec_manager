// Run: node --test .claude/hooks/
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { test } from 'node:test'

const here = import.meta.dirname
const project = (branch = 'feat/x') => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'hooks-'))
  const git = (...a) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...a], { cwd: dir, stdio: 'pipe' })
  git('init', '-q', '-b', branch)
  git('commit', '-q', '--allow-empty', '-m', 'start')
  return dir
}
const run = (hook, input, dir = project()) => {
  const r = spawnSync('node', [path.join(here, hook + '.mjs')], { input: JSON.stringify(input), encoding: 'utf8', env: { ...process.env, CLAUDE_PROJECT_DIR: dir } })
  return { code: r.status, err: r.stderr, out: r.stdout }
}
const write = (file, content = '') => ({ tool_input: { file_path: file, content } })

test('generated and copied files are protected', () => {
  for (const f of ['ui/src/components/Button/Button.tsx', 'ui/src/styles/theme.css', 'ui/src/api/schema.ts', 'internal/httpapi/v1/server.gen.go']) assert.equal(run('guard-generated', write(f)).code, 2, f)
  for (const f of ['ui/src/parts/SiteSwitcher.tsx', 'internal/core/bans/bans.go', '/elsewhere/ui/src/styles/theme.css', 'internal/store/migrations/0009_new.sql']) assert.equal(run('guard-generated', write(f)).code, 0, f)
})

test('a migration that is on dev is never changed', () => {
  const dir = project()
  const git = (...a) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...a], { cwd: dir, stdio: 'pipe' })
  const file = 'internal/store/migrations/0001_start.sql'
  mkdirSync(path.join(dir, path.dirname(file)), { recursive: true })
  writeFileSync(path.join(dir, file), 'select 1;\n')
  git('add', '.'); git('commit', '-q', '-m', 'migration')
  assert.equal(run('guard-generated', write(file), dir).code, 0, 'not released yet')
  git('update-ref', 'refs/remotes/origin/dev', 'HEAD')
  assert.equal(run('guard-generated', write(file), dir).code, 2, 'on dev')
})

test('YADS rules', () => {
  const bad = ['bg-red-500', 'text-white', 'border-t-gray-200', 'dark:bg-surface-border', 'dark:hover:text-content-subtle', 'font-medium', 'rounded-lg', 'uppercase', 'bg-gradient-to-r']
  for (const c of bad) {
    const r = run('guard-yads', write('ui/src/pages/A.tsx', `<p className="p-2 ${c}">x</p>`))
    assert.equal(r.code, 2, c)
    assert.match(r.err, new RegExp(c.split(':').pop().slice(0, 8)))
  }
  assert.equal(run('guard-yads', write('ui/src/pages/A.tsx', "const c = '#ff0000'")).code, 2)
  assert.equal(run('guard-yads', write('ui/src/pages/A.tsx', '<p>Wait — loading</p>')).code, 2)
  const good = `<a href="#decade" className="rounded-button bg-surface-background-primary font-semibold text-content-subtle rounded-full dark:hidden">{x ?? '—'} &#8230;</a>`
  assert.equal(run('guard-yads', write('ui/src/pages/A.tsx', good)).err, '')
  assert.equal(run('guard-yads', write('web/src/Old.tsx', 'bg-red-500')).code, 0, 'the old app is not checked')
  assert.equal(run('guard-yads', { tool_input: { file_path: 'ui/src/pages/A.tsx', new_string: 'text-black' } }).code, 2, 'edits are checked too')
})

test('git guard', () => {
  const git = (command, branch) => run('guard-git', { tool_input: { command } }, project(branch)).code
  for (const c of ['git push origin main', 'git push origin HEAD:dev', 'git push origin v3', 'git push -f origin feat/x', 'git push --force-with-lease', 'git push origin +feat/x', 'make test && git push origin main', 'git commit --no-verify -m x', 'git commit -nm x', 'git -C . push origin release/3.0', 'gh pr merge 5 --squash', 'git push origin --all']) assert.equal(git(c), 2, c)
  for (const c of ['git push -u origin feat/x', 'git push', 'git commit -m "push to main -n"', 'git log --oneline main', 'echo main', 'git push origin feat/main-menu']) assert.equal(git(c), 0, c)
  assert.equal(git('git push', 'main'), 2, 'on main, a bare push goes to main')
  const refused = run('guard-git', { tool_input: { command: 'git push origin main' } }).err
  assert.match(refused, /into v3\b/)
  assert.doesNotMatch(refused, /\bdev\b/)
})

test('the gate checks only what changed, and lets go after three tries', () => {
  const dir = project()
  writeFileSync(path.join(dir, 'checks.mk'), 'check-go:\n\t@echo lint problem; exit 1\ncheck-ui:\n\t@echo ui ran; exit 1\n')
  const stop = () => run('gate', { session_id: path.basename(dir) }, dir)
  assert.equal(stop().code, 0, 'nothing relevant changed')
  mkdirSync(path.join(dir, 'internal'))
  writeFileSync(path.join(dir, 'internal/a.go'), 'package a\n')
  for (let i = 1; i <= 3; i++) {
    const r = stop()
    assert.equal(r.code, 2)
    assert.match(r.err, /lint problem/)
    assert.doesNotMatch(r.err, /ui ran/)
  }
  const last = stop()
  assert.equal(last.code, 0)
  assert.match(last.out, /NOT done/)
  writeFileSync(path.join(dir, 'checks.mk'), 'check-go:\n\t@true\n')
  assert.equal(stop().code, 0)
})

test('the session start message never fails', () => {
  const dir = project()
  mkdirSync(path.join(dir, 'plans'))
  writeFileSync(path.join(dir, 'plans/CURRENT.md'), 'Phase 1')
  const r = run('setup', {}, dir)
  assert.equal(r.code, 0)
  assert.match(r.out, /Phase 1/)
})

test('a broken message does not break the hooks', () => {
  for (const h of ['guard-generated', 'guard-yads', 'guard-git', 'check-go', 'check-ui']) {
    const r = spawnSync('node', [path.join(here, h + '.mjs')], { input: 'not json', encoding: 'utf8', env: { ...process.env, CLAUDE_PROJECT_DIR: project() } })
    assert.equal(r.status, 0, h + r.stderr)
  }
})
