// PreToolUse: generated and copied files are changed at their source, never by hand.
import { block, event, inside } from './lib.mjs'

const sources = [
  [/^internal\/httpapi\/v1\/.*\.gen\.go$/, 'Change api/openapi.yaml, then run: make -f checks.mk generate'],
  [/^ui\/src\/api\/schema\.ts$/, 'Change api/openapi.yaml, then run: make -f checks.mk generate'],
  [/^ui\/src\/styles\/theme\.css$/, 'This is the YADS theme. Use its tokens; do not edit it.'],
  [/^ui\/src\/components\/[A-Z][^/]*\//, 'This is a YADS component, copied unchanged. Compose it in ui/src/parts instead.'],
  [/^internal\/store\/migrations\/.*\.sql$/, null],
]
const file = inside(event().tool_input?.file_path)
for (const [pattern, fix] of sources) {
  if (!pattern.test(file)) continue
  if (fix) block(`${file} is generated or copied. ${fix}`)
  // A released migration must never change: people already ran it.
  const { git } = await import('./lib.mjs')
  if (git('ls-tree', 'origin/main', '--', file)) block(`${file} is already released. Add a new migration instead.`)
}
