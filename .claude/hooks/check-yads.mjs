// CI: check every file. Usage: node .claude/hooks/check-yads.mjs
import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { root } from './lib.mjs'
import { applies, check } from './yads-rules.mjs'

let files = []
try { files = readdirSync(path.join(root, 'ui/src'), { recursive: true }).map((f) => 'ui/src/' + String(f).split(path.sep).join('/')).filter(applies) } catch { console.log('ui/src does not exist yet'); process.exit(0) }
const bad = files.flatMap((f) => check(readFileSync(path.join(root, f), 'utf8')).map((x) => `${f}:${x.line}: ${x.text}: ${x.why}`))
console.log(bad.length ? bad.join('\n') : `${files.length} files follow the YADS rules`)
process.exit(bad.length ? 1 : 0)
