#!/usr/bin/env node
// Fails when the product grows over a limit. Raising a limit needs the owner.
// Usage: node scripts/check-budgets.mjs [--binary path] [--ui folder] [--pid number]
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import path from 'node:path'
import { parseArgs } from 'node:util'
import { gzipSync } from 'node:zlib'

const { values: o } = parseArgs({ options: { binary: { type: 'string', default: 'dist/crowdsec-manager' }, ui: { type: 'string', default: 'ui/dist' }, pid: { type: 'string' } } })
const MB = 1024 * 1024, KB = 1024
const rows = []
const limit = (name, value, max, unit) => rows.push({ name, value, max, unit, ok: value <= max })
const gz = (f) => gzipSync(readFileSync(f), { level: 9 }).length

if (existsSync(o.binary)) limit('Server program', statSync(o.binary).size, 25 * MB, MB)
else rows.push({ name: `Server program (${o.binary} not found)`, ok: false })

const index = path.join(o.ui, 'index.html')
if (existsSync(index)) {
  // What the first page really loads: files named in index.html.
  const first = [...readFileSync(index, 'utf8').matchAll(/(?:src|href)="\/?([^"?]+\.(?:js|css))"/g)].map((m) => path.join(o.ui, m[1]))
  limit('First page, gzipped', first.reduce((n, f) => n + gz(f), 0), 150 * KB, KB)
  for (const f of readdirSync(o.ui, { recursive: true }).map((f) => path.join(o.ui, String(f))).filter((f) => f.endsWith('.js') && !first.includes(f))) {
    limit(path.basename(f) + ', gzipped', gz(f), (/map|terminal/i.test(f) ? 120 : 100) * KB, KB)
  }
} else rows.push({ name: `Web files (${index} not found)`, ok: false })

if (o.pid) limit('Memory when idle', Number(execFileSync('ps', ['-o', 'rss=', '-p', o.pid], { encoding: 'utf8' })) * KB, 30 * MB, MB)

for (const r of rows) console.log(`${r.ok ? 'ok  ' : 'OVER'} ${r.name}${r.max ? `: ${(r.value / r.unit).toFixed(1)} of ${r.max / r.unit} ${r.unit === MB ? 'MB' : 'KB'}` : ''}`)
process.exit(rows.every((r) => r.ok) ? 0 : 1)
