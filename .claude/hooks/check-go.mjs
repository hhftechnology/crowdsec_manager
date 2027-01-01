// PostToolUse: format, vet and lint only the package that changed. The full check runs at the end.
import path from 'node:path'
import { block, event, failure, git, inside } from './lib.mjs'

const file = inside(event().tool_input?.file_path)
if (/\.go$/.test(file) && !/\.gen\.go$/.test(file)) {
  const pkg = './' + path.posix.dirname(file)
  // Old code in the same package must not block new work.
  const only = git('rev-parse', '-q', '--verify', 'origin/v3') ? ['--new-from-merge-base=origin/v3'] : []
  const bad = failure('gofmt', ['-w', file]) || failure('go', ['vet', pkg]) || failure('golangci-lint', ['run', ...only, pkg])
  if (bad) block(`${file} was saved, but ${pkg} has problems:\n${bad}`)
}
