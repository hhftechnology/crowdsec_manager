package httpapi

import (
	"context"
	"net/http"

	v1 "github.com/hhftechnology/crowdsec-manager/internal/httpapi/v1"
)

// Server answers every operation of the description. Set System before use. Without Accounts, the
// sign-in operations answer that they are not built.
type Server struct {
	*System
	*Accounts
	unbuilt
}

// unbuilt answers the operations that are described but not built yet. A task that builds one removes
// its method here; the compiler then insists that the new one exists.
type unbuilt struct{}

func later() error { return Fail(http.StatusNotImplemented, notBuilt) }

// GetOverview is not built yet.
func (unbuilt) GetOverview(context.Context, v1.GetOverviewRequestObject) (v1.GetOverviewResponseObject, error) {
	return nil, later()
}

// ListDecisions is not built yet.
func (unbuilt) ListDecisions(context.Context, v1.ListDecisionsRequestObject) (v1.ListDecisionsResponseObject, error) {
	return nil, later()
}

// CreateBan is not built yet.
func (unbuilt) CreateBan(context.Context, v1.CreateBanRequestObject) (v1.CreateBanResponseObject, error) {
	return nil, later()
}

// AddAllowlistEntry is not built yet.
func (unbuilt) AddAllowlistEntry(context.Context, v1.AddAllowlistEntryRequestObject) (v1.AddAllowlistEntryResponseObject, error) {
	return nil, later()
}

// StreamEvents is not built yet.
func (unbuilt) StreamEvents(context.Context, v1.StreamEventsRequestObject) (v1.StreamEventsResponseObject, error) {
	return nil, later()
}

var _ v1.StrictServerInterface = &Server{}
