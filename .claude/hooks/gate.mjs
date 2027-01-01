// Stop: do not finish while the checks for what changed fail.
// After three tries it lets go and says so, so a broken tool cannot trap anyone. CI still blocks the merge.
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { block, event, failure, git } from './lib.mjs'

const e = event()
const base = git('merge-base', 'HEAD', 'origin/v3') || 'HEAD'
const files = [...new Set([...git('diff', '--name-only', base).split('\n'), ...git('ls-files', '--others', '--exclude-standard').split('\n')])].filter(Boolean)
const areas = [
  ['check-go', /\.go$|^go\.(mod|sum)$|^\.golangci\.yml$/],
  ['check-ui', /^ui\//],
  ['check-api', /^api\/|^ui\/src\/api\/|\.gen\.go$/],
  ['check-hooks', /^\.claude\//],
].filter(([, re]) => files.some((f) => re.test(f))).map(([target]) => target)

if (areas.length) {
  const dir = path.join(os.tmpdir(), 'csm-gate')
  const file = path.join(dir, String(e.session_id ?? 'local').replace(/[^\w-]/g, ''))
  const bad = failure('make', ['-f', 'checks.mk', ...areas])
  if (!bad) rmSync(file, { force: true })
  else {
    let tries = 0
    try { tries = Number(readFileSync(file, 'utf8')) || 0 } catch { /* first try */ }
    if (tries >= 3) {
      rmSync(file, { force: true })
      console.log(JSON.stringify({ systemMessage: `The checks still fail after 3 tries (${areas.join(', ')}). This work is NOT done. Last output:\n${bad.slice(-1500)}` }))
    } else {
      mkdirSync(dir, { recursive: true })
      writeFileSync(file, String(tries + 1))
      block(`Not done yet. ${areas.join(', ')} failed (try ${tries + 1} of 3):\n${bad}`)
    }
  }
}
