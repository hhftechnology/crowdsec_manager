// Run: node --test scripts/yads.test.mjs
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { test } from 'node:test'
import { copy, files, plainSource, verify } from './yads.mjs'

const item = (name, paths, deps = []) => ({ name, files: paths.map((p) => ({ path: p })), registryDependencies: deps.map((d) => '@yads/' + d) })
const registry = {
  items: [
    item('lib-cn', ['src/lib/cn.ts']),
    item('icon', ['src/components/Icon/Icon.tsx'], ['lib-cn']),
    item('button', ['src/components/Button/Button.tsx', 'src/components/Button/index.ts'], ['icon', 'lib-cn']),
    item('sneaky', ['src/components/Sneaky/NOTES.md']),
    item('outside', ['../etc/passwd']),
  ],
}

/** A YADS checkout with a licence and every file of the registry above. */
const checkout = () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'yads-src-'))
  writeFileSync(path.join(dir, 'registry.json'), JSON.stringify(registry))
  writeFileSync(path.join(dir, 'LICENSE'), 'MIT License\n\nCopyright (c) 2026 Nathan Sanders\n')
  for (const p of registry.items.flatMap((i) => i.files.map((f) => f.path)).filter((p) => p.startsWith('src/'))) {
    mkdirSync(path.join(dir, path.dirname(p)), { recursive: true })
    writeFileSync(path.join(dir, p), `// ${p}\n`)
  }
  return dir
}

test('a component brings the components and files it needs, each once', () => {
  assert.deepEqual(files(registry, ['button']), ['src/components/Button/Button.tsx', 'src/components/Button/index.ts', 'src/components/Icon/Icon.tsx', 'src/lib/cn.ts'])
})

test('a note or a file outside src is refused', () => {
  assert.throws(() => files(registry, ['sneaky']), /NOTES\.md/)
  assert.throws(() => files(registry, ['outside']), /outside src/)
})

test('an unknown name is refused', () => {
  assert.throws(() => files(registry, ['no-such']), /no-such/)
})

test('files are copied unchanged, with the licence and where they came from', () => {
  const from = checkout()
  const ui = mkdtempSync(path.join(os.tmpdir(), 'yads-ui-'))
  copy({ from, ui, names: ['button'], source: 'https://example.test/yads', commit: 'abc123' })
  assert.equal(readFileSync(path.join(ui, 'src/components/Button/Button.tsx'), 'utf8'), '// src/components/Button/Button.tsx\n')
  assert.match(readFileSync(path.join(ui, 'src/components/LICENSE'), 'utf8'), /Nathan Sanders/)
  const made = JSON.parse(readFileSync(path.join(ui, 'src/components/yads.json'), 'utf8'))
  assert.equal(made.source, 'https://example.test/yads')
  assert.equal(made.commit, 'abc123')
  assert.deepEqual(made.items, ['button'])
  assert.equal(Object.keys(made.files).length, 4)
  assert.deepEqual(verify(ui), [])
})

test('a comment line that points to a note of YADS is left out, and its line number is listed', () => {
  const from = checkout()
  writeFileSync(path.join(from, 'src/components/Button/Button.tsx'), '/**\n * A button.\n * See the component\'s `NOTES.md` for why.\n */\n    // `NOTES.md`; do not turn it back.\nexport const b = 1\n/*  see Nav/NOTES.md for why. */\n')
  const ui = mkdtempSync(path.join(os.tmpdir(), 'yads-ui-'))
  copy({ from, ui, names: ['button'], source: 's', commit: 'c' })
  assert.equal(readFileSync(path.join(ui, 'src/components/Button/Button.tsx'), 'utf8'), '/**\n * A button.\n */\nexport const b = 1\n')
  const made = JSON.parse(readFileSync(path.join(ui, 'src/components/yads.json'), 'utf8'))
  assert.deepEqual(made.removed, { 'src/components/Button/Button.tsx': [3, 5, 7] })
  assert.doesNotMatch(JSON.stringify(made), /NOTES/)
  assert.deepEqual(verify(ui), [])
})

test('a line that is not a comment is never left out: the copy stops instead', () => {
  const from = checkout()
  writeFileSync(path.join(from, 'src/lib/cn.ts'), "export const x = 1 // FINDINGS.md\n")
  assert.throws(() => copy({ from, ui: mkdtempSync(path.join(os.tmpdir(), 'yads-ui-')), names: ['lib-cn'], source: 's', commit: 'c' }), /cn\.ts:1/)
})

test('a changed or missing YADS file is found', () => {
  const from = checkout()
  const ui = mkdtempSync(path.join(os.tmpdir(), 'yads-ui-'))
  copy({ from, ui, names: ['button'], source: 's', commit: 'c' })
  writeFileSync(path.join(ui, 'src/components/Icon/Icon.tsx'), '// changed by hand\n')
  assert.deepEqual(verify(ui), ['ui/src/components/Icon/Icon.tsx: changed since it was copied from YADS; copy it again instead'])
})

test('without a copy of YADS there is nothing to check', () => {
  assert.deepEqual(verify(mkdtempSync(path.join(os.tmpdir(), 'yads-ui-'))), [])
})

test('a link in the checkout is refused, so no file from elsewhere on the machine is copied', () => {
  const from = checkout()
  const secret = path.join(mkdtempSync(path.join(os.tmpdir(), 'elsewhere-')), 'key')
  writeFileSync(secret, 'not for the product\n')
  rmSync(path.join(from, 'src/lib/cn.ts'))
  symlinkSync(secret, path.join(from, 'src/lib/cn.ts'))
  const ui = mkdtempSync(path.join(os.tmpdir(), 'yads-ui-'))
  assert.throws(() => copy({ from, ui, names: ['lib-cn'], source: 's', commit: 'c' }), /src\/lib\/cn\.ts is a link/)
})

test('a linked folder in the checkout is refused too', () => {
  const from = checkout()
  const elsewhere = mkdtempSync(path.join(os.tmpdir(), 'elsewhere-'))
  writeFileSync(path.join(elsewhere, 'Icon.tsx'), '// elsewhere\n')
  rmSync(path.join(from, 'src/components/Icon'), { recursive: true })
  symlinkSync(elsewhere, path.join(from, 'src/components/Icon'))
  assert.throws(() => copy({ from, ui: mkdtempSync(path.join(os.tmpdir(), 'yads-ui-')), names: ['icon'], source: 's', commit: 'c' }), /src\/components\/Icon is a link/)
})

test('the source written to the manifest holds no user, password or token', () => {
  assert.equal(plainSource('https://x-access-token:abc123@github.com/nathan-sanders/yet-another-design-system.git'), 'https://github.com/nathan-sanders/yet-another-design-system.git')
  assert.equal(plainSource('https://github.com/a/b?token=1#x'), 'https://github.com/a/b')
  assert.equal(plainSource('git@github.com:a/b.git'), 'github.com/a/b.git')
})

test('a file of its own among the YADS files is found, so it cannot skip the rules', () => {
  const from = checkout()
  const ui = mkdtempSync(path.join(os.tmpdir(), 'yads-ui-'))
  copy({ from, ui, names: ['button'], source: 's', commit: 'c' })
  mkdirSync(path.join(ui, 'src/components/Mine'), { recursive: true })
  writeFileSync(path.join(ui, 'src/components/Mine/Mine.tsx'), 'export const m = 1\n')
  writeFileSync(path.join(ui, 'src/lib/presence.ts'), 'export const p = 1\n')
  assert.deepEqual(verify(ui), ['ui/src/components/Mine/Mine.tsx: not copied from YADS; put our own parts in ui/src/parts', 'ui/src/lib/presence.ts: not copied from YADS; put our own parts in ui/src/parts'])
})
