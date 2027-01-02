// Run: node --test scripts/check-yads.test.mjs
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { test } from 'node:test'
import { applies, check, scan } from './check-yads.mjs'

test('what YADS forbids is found', () => {
  for (const c of ['bg-red-500', 'text-white', 'border-t-gray-200', 'dark:bg-surface-border', 'font-medium', 'rounded-lg', 'uppercase', 'bg-gradient-to-r']) assert.ok(check(`<p className="p-2 ${c}">x</p>`).length > 0, c)
  assert.equal(check("const c = '#ff0000'").length, 1)
  assert.equal(check('<p>Wait — loading</p>').length, 1)
})

test('what YADS allows passes', () => {
  assert.deepEqual(check(`<a href="#decade" className="rounded-button bg-surface-background-primary font-semibold dark:hidden">{x ?? '—'} &#8230;</a>`), [])
})

test('the files of YADS itself are not checked', () => {
  assert.equal(applies('ui/src/components/Button/Button.tsx'), false)
  assert.equal(applies('ui/src/pages/A.tsx'), true)
})

test('a bad file is named with its line', () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'yads-'))
  mkdirSync(path.join(root, 'ui/src/pages'), { recursive: true })
  writeFileSync(path.join(root, 'ui/src/pages/A.tsx'), '\n<p className="text-white">x</p>\n')
  const { files, bad } = scan(root)
  assert.equal(files, 1)
  assert.match(bad[0], /^ui\/src\/pages\/A\.tsx:2: text-white/)
})

test('a YADS file changed by hand fails the check', () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'yads-'))
  mkdirSync(path.join(root, 'ui/src/components/Button'), { recursive: true })
  writeFileSync(path.join(root, 'ui/src/components/Button/Button.tsx'), 'changed\n')
  writeFileSync(path.join(root, 'ui/src/components/yads.json'), JSON.stringify({ files: { 'src/components/Button/Button.tsx': '0'.repeat(64) } }))
  assert.deepEqual(scan(root).bad, ['ui/src/components/Button/Button.tsx: changed since it was copied from YADS; copy it again instead'])
})
