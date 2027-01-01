// SessionStart: say which tools are missing and what phase we are in. Never blocks.
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { root } from './lib.mjs'

const need = { go: [['version'], '1.27'], node: [['--version'], '22'], 'golangci-lint': [['version'], '2.'] }
const out = []
for (const [cmd, [args, want]] of Object.entries(need)) {
  const text = spawnSync(cmd, args, { encoding: 'utf8' }).stdout || ''
  const have = text.match(/\d+\.\d+(\.\d+)?/)?.[0]
  if (!have) out.push(`MISSING: ${cmd} (need ${want})`)
  else if (have.localeCompare(want, 'en', { numeric: true }) < 0) out.push(`OLD: ${cmd} ${have} (need ${want})`)
}
const phase = path.join(root, 'plans', 'CURRENT.md')
if (existsSync(phase)) out.push(readFileSync(phase, 'utf8').trim())
out.push('Rules: CLAUDE.md. Before you finish: make -f checks.mk check')
console.log(out.join('\n'))
