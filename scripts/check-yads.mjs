// Checks ui/src against the YADS rules. Usage: node scripts/check-yads.mjs
import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { verify } from './yads.mjs'

const palette = 'slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose'
const colour = 'bg|text|border|ring|fill|stroke|from|via|to|shadow|outline|divide|decoration|accent|caret|placeholder'
const rules = [
  [new RegExp(`(?<![\\w-])(?:${colour})-(?:[trblxyse]-)?(?:${palette})-\\d{2,3}\\b`), 'palette colour; use a semantic token such as bg-surface-background-primary'],
  [new RegExp(`(?<![\\w-])(?:${colour})-(?:white|black)\\b`), 'white or black; use a semantic token'],
  [/(?<![\w&/-]|href=")#(?:[0-9a-f]{8}|[0-9a-f]{6}|[0-9a-f]{3,4})\b(?!-)/i, 'hex colour; use a semantic token'],
  [/\b(?:rgba?|hsla?|oklch)\(/, 'raw colour; use a semantic token'],
  [new RegExp(`\\bdark:(?:[a-z-]+:)*(?:${colour})-[\\w-]*`), 'dark: colour; tokens switch by themselves'],
  [/(?<![\w-])font-(?:thin|extralight|light|medium|extrabold|black)\b/, 'font weight; only normal, semibold and bold exist'],
  [/(?<![\w-])rounded(?:-[trblse]{1,2})?-(?:sm|md|lg|xl|2xl|3xl|4xl)\b/, 'raw radius; use a role such as rounded-container-outer'],
  [/(?<![\w-])(?:uppercase|tracking-(?:wide|wider|widest))\b/, 'capital labels; use sentence case'],
  [/(?<![\w-])bg-(?:gradient|linear|radial|conic)-/, 'gradient'],
]

/** Returns [{line, text, why}] for one file. */
export const check = (source) => {
  const found = []
  source.split('\n').forEach((line, i) => {
    if (/^\s*(?:\/\/|\*|\/\*)/.test(line)) return
    for (const [re, why] of rules) {
      const m = line.match(re)
      if (m) found.push({ line: i + 1, text: m[0], why })
    }
    // "—" alone marks a missing value. Inside a sentence it is not our style.
    if (/[A-Za-z,.] ?— ?[A-Za-z]/.test(line)) found.push({ line: i + 1, text: '—', why: 'em dash in a sentence; use a comma or full stop' })
  })
  return found
}
/** Files the rules apply to. YADS's own files are excluded, tests are not. */
export const applies = (file) => /^ui\/src\/.*\.(tsx?|css)$/.test(file) && !/^ui\/src\/(components\/[A-Z]|styles\/theme\.css|api\/schema\.ts|lib\/(cn|focus|layers|platform|presence|viewport)\.ts)/.test(file)

/** Every problem under ui/src in this folder, as readable lines, and how many files were read. */
export const scan = (root) => {
  const files = readdirSync(path.join(root, 'ui/src'), { recursive: true }).map((f) => 'ui/src/' + String(f).split(path.sep).join('/')).filter(applies)
  const bad = files.flatMap((f) => check(readFileSync(path.join(root, f), 'utf8')).map((x) => `${f}:${x.line}: ${x.text}: ${x.why}`))
  // YADS's own files are not read by the rules above, but they must stay as they were copied.
  return { files: files.length, bad: [...bad, ...verify(path.join(root, 'ui'))] }
}

if (process.argv[1] && path.resolve(process.argv[1]) === import.meta.filename) {
  const { files, bad } = scan(process.cwd())
  console.log(bad.length ? bad.join('\n') : `${files} files follow the YADS rules`)
  process.exit(bad.length ? 1 : 0)
}
