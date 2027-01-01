// PreToolUse: refuse an edit that brings in something YADS forbids.
import { block, event, inside } from './lib.mjs'
import { applies, check } from './yads-rules.mjs'

const input = event().tool_input ?? {}
const file = inside(input.file_path)
if (applies(file)) {
  const found = check(input.content ?? input.new_string ?? '')
  if (found.length) block(`YADS rules for ${file}:\n` + found.slice(0, 10).map((f) => `  "${f.text}": ${f.why}`).join('\n'))
}
