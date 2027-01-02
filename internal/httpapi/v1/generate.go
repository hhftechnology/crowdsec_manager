// Package v1 is the server side of api/openapi.yaml. Everything in api.gen.go is generated from it:
// change the description, then run go generate ./internal/httpapi/...
package v1

// No embedded-spec: it brings packages that are not allowed. Package api embeds the description.
//go:generate go tool -modfile=../../../tools/go.mod oapi-codegen -generate models,std-http-server,strict-server -package v1 -o api.gen.go ../../../api/openapi.yaml
