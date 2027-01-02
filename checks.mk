# The checks. People and CI run these same targets.
.PHONY: check check-go check-ui check-api generate budgets

check: check-go check-ui check-api

check-go:
	@out=$$(gofmt -l .) && test -z "$$out" || { echo "$$out"; echo "run gofmt -w"; exit 1; }
	go vet ./...
	golangci-lint run ./...
	go test -race -shuffle=on ./...

check-ui:
	node --test scripts/check-yads.test.mjs scripts/yads.test.mjs
	@if [ -f ui/package.json ]; then node scripts/check-yads.mjs && cd ui && npx --no-install tsc --noEmit && npx --no-install oxlint src && npx --no-install vitest run; else echo "ui/ does not exist yet"; fi

# Generated code must match the description.
check-api: generate
	@git diff --exit-code -- internal/httpapi/v1 ui/src/api && test -z "$$(git status --porcelain -- internal/httpapi/v1 ui/src/api)" || { echo "commit the generated files"; exit 1; }

generate:
	@if [ -f api/openapi.yaml ]; then go generate ./internal/httpapi/... && { [ ! -f ui/package.json ] || (cd ui && npm run -s api); }; else echo "api/openapi.yaml does not exist yet"; fi

budgets:
	node scripts/check-budgets.mjs
