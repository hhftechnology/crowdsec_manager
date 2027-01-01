// Shared by all hooks. Plain Node, no packages, so hooks also work on Windows.
import { execFileSync, spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import path from 'node:path'

export const root = process.env.CLAUDE_PROJECT_DIR || process.cwd()

/** The event Claude Code sends on standard input. */
export const event = () => {
  try { return JSON.parse(readFileSync(0, 'utf8') || '{}') } catch { return {} }
}
/** Path inside the project with forward slashes, or '' when outside it. */
export const inside = (file) => {
  if (!file) return ''
  const rel = path.relative(root, path.resolve(root, file)).split(path.sep).join('/')
  return rel.startsWith('..') ? '' : rel
}
/** Exit code 2 stops the action and shows the reason to Claude. */
export const block = (reason) => { process.stderr.write(reason + '\n'); process.exit(2) }

export const git = (...args) => {
  try { return execFileSync('git', args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim() } catch { return '' }
}
/** Runs a program without a shell. Returns its output when it fails, '' when it passes. */
export const failure = (cmd, args, cwd = root) => {
  const r = spawnSync(cmd, args, { cwd, encoding: 'utf8', shell: process.platform === 'win32' && cmd !== 'go' })
  if (r.error?.code === 'ENOENT') return `${cmd} is not installed. Run the setup in docs/repo-structure.md.`
  return r.status === 0 ? '' : ((r.stdout || '') + (r.stderr || '')).trim().slice(-4000) || `${cmd} failed`
}
