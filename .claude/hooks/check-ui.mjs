// PostToolUse: type-check and lint the changed file.
import path from 'node:path'
import { block, event, failure, inside, root } from './lib.mjs'

const file = inside(event().tool_input?.file_path)
if (/^ui\/src\/.*\.tsx?$/.test(file)) {
  const ui = path.join(root, 'ui')
  const bad = failure('npx', ['--no-install', 'tsc', '--noEmit', '--incremental', '--tsBuildInfoFile', 'node_modules/.cache/hook.tsbuildinfo'], ui) || failure('npx', ['--no-install', 'oxlint', file.slice(3)], ui)
  if (bad) block(`${file} was saved, but has problems:\n${bad}`)
}
