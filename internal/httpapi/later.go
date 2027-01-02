package httpapi

import (
	"context"
	"net/http"

	v1 "github.com/hhftechnology/crowdsec-manager/internal/httpapi/v1"
)

// Server answers every operation of the description. Set System before use.
type Server struct {
	*System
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

// GetSetup is not built yet.
func (unbuilt) GetSetup(context.Context, v1.GetSetupRequestObject) (v1.GetSetupResponseObject, error) {
	return nil, later()
}

// SetUp is not built yet.
func (unbuilt) SetUp(context.Context, v1.SetUpRequestObject) (v1.SetUpResponseObject, error) {
	return nil, later()
}

// SignIn is not built yet.
func (unbuilt) SignIn(context.Context, v1.SignInRequestObject) (v1.SignInResponseObject, error) {
	return nil, later()
}

// SignOut is not built yet.
func (unbuilt) SignOut(context.Context, v1.SignOutRequestObject) (v1.SignOutResponseObject, error) {
	return nil, later()
}

// GetMe is not built yet.
func (unbuilt) GetMe(context.Context, v1.GetMeRequestObject) (v1.GetMeResponseObject, error) {
	return nil, later()
}

var _ v1.StrictServerInterface = &Server{}
