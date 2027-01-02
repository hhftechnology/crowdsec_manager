# The checks. People and CI run these same targets.
.PHONY: check check-go check-ui check-api generate budgets check-proxies

check: check-go check-ui check-api

check-go:
	@out=$$(gofmt -l .) && test -z "$$out" || { echo "$$out"; echo "run gofmt -w"; exit 1; }
	go vet ./...
	golangci-lint run ./...
	go test -race -shuffle=on ./...

check-ui:
	node --test scripts/check-yads.test.mjs
	@if [ -f ui/package.json ]; then node scripts/check-yads.mjs && cd ui && npx --no-install tsc --noEmit && npx --no-install oxlint src && npx --no-install vitest run; else echo "ui/ does not exist yet"; fi

# Generated code must match the description.
check-api: generate
	@git diff --exit-code -- internal/httpapi/v1 ui/src/api && test -z "$$(git status --porcelain -- internal/httpapi/v1 ui/src/api)" || { echo "commit the generated files"; exit 1; }

generate:
	@if [ -f api/openapi.yaml ]; then go generate ./internal/httpapi/... && { [ ! -f ui/package.json ] || (cd ui && npm run -s api); }; else echo "api/openapi.yaml does not exist yet"; fi

budgets:
	node scripts/check-budgets.mjs

# The proxy container tests in test/containers, with real proxies and CrowdSec in Docker:
# a changed module's, or all of them when the lab or the job changed. PROXY_BASE is what
# to compare with; empty runs all of them. It is read from the environment, never pasted
# into the commands, because a branch name may hold anything.
PROXY_BASE ?= origin/v3
export PROXY_BASE
check-proxies:
	@set -e; \
	if [ -n "$$PROXY_BASE" ]; then changed=$$(git diff --no-renames --name-only "$$PROXY_BASE...HEAD"); else changed=checks.mk; fi; \
	cd test/containers; \
	out=$$(gofmt -l .) && test -z "$$out" || { echo "$$out"; echo "run gofmt -w"; exit 1; }; \
	go vet -tags proxies ./...; \
	golangci-lint run --config ../../.golangci.yml --build-tags proxies ./...; \
	tags=$$(printf '%s\n' "$$changed" | go run ./proxylab/proxytags); \
	if [ -z "$$tags" ]; then echo "No proxy module and no part of the lab changed."; \
	else echo "Proxy tests: $$tags"; go test -race -shuffle=on -count=1 -timeout 25m -tags "$$tags" ./...; fi
