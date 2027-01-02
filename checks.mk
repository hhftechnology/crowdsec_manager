# The checks. People and CI run these same targets.
.PHONY: check check-go check-ui check-api generate budgets image binaries check-image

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

# The image for this machine's architecture, and the static programs. Each architecture is built on
# its own machine; ARCHES="amd64 arm64" builds the other one too, by emulation, if Docker can.
# DOCKER_BUILD_FLAGS passes more to docker build, such as a proxy's CA file (see the Dockerfile).
IMAGE ?= crowdsec-manager:check
VERSION ?= dev
REVISION ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
ARCHES ?= $(shell go env GOARCH)
BUILD_ARGS = --build-arg VERSION=$(VERSION) --build-arg REVISION=$(REVISION) $(DOCKER_BUILD_FLAGS)

image:
	docker build $(BUILD_ARGS) -t $(IMAGE) .

binaries:
	@set -e; for arch in $(ARCHES); do \
	  docker build $(BUILD_ARGS) --platform linux/$$arch --target program --output type=local,dest=dist/.$$arch . ; \
	  mv dist/.$$arch/crowdsec-manager dist/crowdsec-manager-linux-$$arch; rmdir dist/.$$arch; \
	  echo "dist/crowdsec-manager-linux-$$arch"; \
	done

# The image, the programs and the install tests, as root. CI runs this on amd64 and arm64.
check-image:
	cd test/install && go vet ./... && go vet -tags lab ./... && golangci-lint run ./... && golangci-lint run --build-tags lab ./... && sudo -E env "PATH=$$PATH" go test -count=1 -v ./...
