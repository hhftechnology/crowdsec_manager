// Package proof shows that core may not import net/http. Never merge it.
package proof

import "net/http"

// IsOK reports whether status means success.
func IsOK(status int) bool { return status == http.StatusOK }
