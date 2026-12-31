package validations

import (
	"errors" // LOGZ.IO GRAFANA CHANGE :: APPZ-4235 - refuse data source paths that leave the data source's address
	"net/http"

	"github.com/grafana/grafana/pkg/util" // LOGZ.IO GRAFANA CHANGE :: APPZ-4235 - refuse data source paths that leave the data source's address
)

type OSSPluginRequestValidator struct{}

// LOGZ.IO GRAFANA CHANGE :: APPZ-4235 - refuse data source paths that leave the data source's address
var errDotSegment = errors.New("the request path must not contain . or .. segments")

// Validate is called for data source resource, proxy and health requests. It refuses a request whose path,
// decoded or raw, has a "." or ".." segment: the path is joined to the data source's URL, which ends with the
// account id, so such a segment could point at another account. A nil request (the redirect check of the
// HTTP client) is accepted.
func (*OSSPluginRequestValidator) Validate(_ string, req *http.Request) error {
	if req == nil || req.URL == nil {
		return nil
	}
	if util.HasDotSegment(req.URL.Path) || util.HasDotSegment(req.URL.EscapedPath()) {
		return errDotSegment
	}
	return nil
}

// LOGZ.IO GRAFANA CHANGE :: End

func ProvideValidator() *OSSPluginRequestValidator {
	return &OSSPluginRequestValidator{}
}
