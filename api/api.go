// Package api holds the description of the HTTP API. The server code in internal/httpapi/v1 is generated
// from it, and the gate reads each operation's role from it.
package api

import _ "embed" // for the description

// Description is openapi.yaml as written.
//
//go:embed openapi.yaml
var Description []byte
