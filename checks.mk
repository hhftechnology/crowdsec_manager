# The checks. Hooks, people and CI all run these same targets.
# Lint judges what a branch adds to v3.
BASE ?= origin/v3

.PHONY: check check-go check-ui check-api check-hooks generate budgets

check: check-go check-ui check-api check-hooks

check-go:
	@test -z "$$(gofmt -l cmd internal)" || { gofmt -l cmd internal; echo "run gofmt -w"; exit 1; }
	go vet ./...
	golangci-lint run $$(git rev-parse -q --verify $(BASE) >/dev/null && echo --new-from-merge-base=$(BASE)) ./...
	go test -race -shuffle=on ./...

check-ui:
	node .claude/hooks/check-yads.mjs
	@if [ -f ui/package.json ]; then cd ui && npx --no-install tsc --noEmit && npx --no-install oxlint src && npx --no-install vitest run; else echo "ui/ does not exist yet"; fi

# Generated code must match the description.
check-api: generate
	@git diff --exit-code -- internal/httpapi/v1 ui/src/api || { echo "commit the generated files"; exit 1; }

check-hooks:
	node --test ".claude/hooks/*.test.mjs"

generate:
	@if [ -f api/openapi.yaml ]; then go generate ./internal/httpapi/... && { [ ! -f ui/package.json ] || (cd ui && npm run -s api); }; else echo "api/openapi.yaml does not exist yet"; fi

budgets:
	node scripts/check-budgets.mjs
