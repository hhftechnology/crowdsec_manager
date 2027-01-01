// PreToolUse: protect shared branches and the checks. A guard rail, not a security wall:
// branch protection on GitHub is what really enforces this.
import { block, event, git } from './lib.mjs'

const shared = /^(?:refs\/heads\/)?(?:main|master|dev|v3|release\/.+)$/
const words = (s) => (s.match(/"[^"]*"|'[^']*'|[^\s]+/g) ?? []).map((w) => w.replace(/^["']|["']$/g, ''))

for (const part of (event().tool_input?.command ?? '').split(/&&|\|\||[;|\n]/)) {
  const w = words(part)
  const at = w.findIndex((x) => /(^|\/)(git|gh)$/.test(x))
  if (at < 0) continue
  const args = w.slice(at + 1)
  if (/gh$/.test(w[at])) {
    if (args[0] === 'pr' && args[1] === 'merge') block('Pull requests merge by themselves once the checks pass. Releases are merged by the owner.')
    continue
  }
  while (args[0]?.startsWith('-')) args.splice(0, args[0] === '-C' || args[0] === '-c' ? 2 : 1)
  const [cmd, ...rest] = args
  if (rest.includes('--no-verify') || (cmd === 'commit' && rest.some((a) => /^-[a-z]*n[a-z]*$/.test(a)))) block('Do not skip the checks. Fix what they report.')
  if (cmd !== 'push') continue
  if (rest.some((a) => /^(-[a-z]*f[a-z]*|--force.*|--mirror)$/.test(a) || a.startsWith('+'))) block('Force pushes can destroy other people\'s work. Merge instead.')
  const refs = rest.filter((a) => !a.startsWith('-')).slice(1)
  const targets = refs.length ? refs.map((r) => r.split(':').pop()) : [git('branch', '--show-current')]
  const named = targets.map((t) => (t === 'HEAD' ? git('branch', '--show-current') : t))
  if (rest.includes('--all') || named.some((t) => shared.test(t))) block(`Do not push to ${named.find((t) => shared.test(t)) ?? 'every branch'}. Push your own branch and open a pull request into dev.`)
}
