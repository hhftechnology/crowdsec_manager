// Copies YADS components from a checkout of its repository into ui/src, unchanged.
// Usage: node scripts/yads.mjs <yads checkout> [component ...]
// The components keep YADS's own layout (src/components, src/lib, src/styles), so their imports work as
// they are. ui/src/components/yads.json says where they came from and holds a hash of every file, so
// check-yads.mjs can tell when one was changed by hand.
// The one change: a comment line that points to one of YADS's notes is left out, because the notes stay
// behind. The manifest lists the line numbers. Such a pointer outside a comment stops the copy.
import { execFileSync } from 'node:child_process'
import { copyFileSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import path from 'node:path'

/** What the web app uses. A name brings the components it needs by itself. */
export const used = ['theme', 'app-shell', 'nav', 'top-bar', 'badge', 'banner', 'button', 'dialog', 'field', 'input', 'skeleton', 'toast', 'text', 'link', 'kbd', 'tooltip']

const manifest = 'src/components/yads.json'
// Notes are never copied, only code and styles. YADS keeps notes beside its code, for its own writers.
const notes = /\.md$|(^|\/)\./i
// A comment that points to one of those notes, which stay behind, as NOTES.md.
const pointsToNotes = /\b[A-Z][A-Z_-]*\.md\b/
const comment = /^\s*(\/\/|\/\*|\*)/
const hash = (file) => createHash('sha256').update(readFileSync(file)).digest('hex')

/** Every file that the named components need, with the components they depend on, each once. */
export const files = (registry, names) => {
  const byName = new Map(registry.items.map((i) => [i.name, i]))
  const seen = new Set()
  const visit = (name) => {
    if (seen.has(name)) return
    const item = byName.get(name)
    if (!item) throw new Error(`YADS has no component named ${name}`)
    seen.add(name)
    for (const d of item.registryDependencies ?? []) visit(d.replace(/^@yads\//, ''))
  }
  names.forEach(visit)
  const out = new Set()
  for (const name of seen) {
    for (const { path: p } of byName.get(name).files ?? []) {
      if (!p.startsWith('src/') || path.posix.normalize(p) !== p) throw new Error(`${name}: ${p} is outside src`)
      if (notes.test(p)) throw new Error(`${name}: ${p} is a note of YADS, not code; notes are not copied`)
      out.add(p)
    }
  }
  return [...out].sort()
}

/** Stops when a file or a folder on its way is a link: it could bring any file of this machine along. */
const noLinks = (from, p) => {
  const parts = p.split('/')
  for (let i = 1; i <= parts.length; i++) {
    const rel = parts.slice(0, i).join('/')
    if (lstatSync(path.join(from, rel)).isSymbolicLink()) throw new Error(`${rel} is a link in the YADS checkout; only plain files are copied`)
  }
}

/** Where YADS came from, as written in the manifest: no user, password, token, query or fragment. */
export const plainSource = (remote) => {
  const scp = /^[^@/]+@([^:/]+):(.+)$/.exec(remote)
  if (scp) return `${scp[1]}/${scp[2]}`
  const u = new URL(remote)
  u.username = ''
  u.password = ''
  u.search = ''
  u.hash = ''
  return u.toString()
}

/** Copies the components into ui, with YADS's licence beside them, and writes the manifest. */
export const copy = ({ from, ui, names, source, commit }) => {
  for (const f of ['registry.json', 'LICENSE']) noLinks(from, f)
  const registry = JSON.parse(readFileSync(path.join(from, 'registry.json'), 'utf8'))
  const list = files(registry, names)
  const hashes = {}
  const removed = {}
  for (const p of list) {
    noLinks(from, p)
    mkdirSync(path.join(ui, path.dirname(p)), { recursive: true })
    const lines = readFileSync(path.join(from, p), 'utf8').split('\n')
    const gone = []
    const kept = lines.filter((text, i) => {
      if (!pointsToNotes.test(text)) return true
      if (!comment.test(text)) throw new Error(`${p}:${i + 1} points to a note of YADS outside a comment; look at it and decide`)
      gone.push(i + 1) // the line number only: its text is what the product must not hold
      return false
    })
    if (gone.length) removed[p] = gone
    writeFileSync(path.join(ui, p), gone.length ? kept.join('\n') : readFileSync(path.join(from, p)))
    hashes[p] = hash(path.join(ui, p))
  }
  mkdirSync(path.join(ui, 'src/components'), { recursive: true })
  copyFileSync(path.join(from, 'LICENSE'), path.join(ui, 'src/components/LICENSE'))
  writeFileSync(path.join(ui, manifest), JSON.stringify({ source, commit, items: names, removed, files: hashes }, null, 2) + '\n')
  return list
}

// Where YADS's files go. Nothing else may live there, because check-yads does not read these folders.
const theirs = (p) => p !== 'src/components/LICENSE' && /^src\/(components\/[A-Z]|styles\/theme\.css$|lib\/(cn|focus|layers|platform|presence|viewport)\.ts$)/.test(p)
const walk = (dir, rel = '') => !existsSync(dir) ? [] : readdirSync(dir, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? walk(path.join(dir, e.name), `${rel}${e.name}/`) : [`${rel}${e.name}`])

/** Every copied file that was changed or removed since, and every file of our own among them, as readable lines. ui is the ui folder. */
export const verify = (ui) => {
  if (!existsSync(path.join(ui, manifest))) return []
  const { files: hashes } = JSON.parse(readFileSync(path.join(ui, manifest), 'utf8'))
  const changed = Object.entries(hashes).flatMap(([p, h]) => {
    const file = path.join(ui, p)
    if (!existsSync(file)) return [`ui/${p}: missing; copy YADS again`]
    return hash(file) === h ? [] : [`ui/${p}: changed since it was copied from YADS; copy it again instead`]
  })
  const own = walk(path.join(ui, 'src')).map((p) => `src/${p}`).filter((p) => theirs(p) && !(p in hashes)).sort()
  return [...changed, ...own.map((p) => `ui/${p}: not copied from YADS; put our own parts in ui/src/parts`)]
}

if (process.argv[1] && path.resolve(process.argv[1]) === import.meta.filename) {
  const [from, ...names] = process.argv.slice(2)
  if (!from) {
    console.error('Usage: node scripts/yads.mjs <yads checkout> [component ...]')
    process.exit(2)
  }
  const git = (...a) => execFileSync('git', ['-C', from, ...a], { encoding: 'utf8' }).trim()
  if (git('status', '--porcelain')) throw new Error(`${from} has changes of its own; use a clean checkout`)
  const list = copy({ from, ui: path.resolve(import.meta.dirname, '../ui'), names: names.length ? names : used, source: plainSource(git('remote', 'get-url', 'origin')), commit: git('rev-parse', 'HEAD') })
  console.log(`${list.length} files copied from YADS ${git('rev-parse', '--short', 'HEAD')}`)
}
