// LOGZ.IO GRAFANA CHANGE :: APPZ-4235 - refuse data source paths that leave the data source's address
package validations

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOSSPluginRequestValidator_DotSegments(t *testing.T) {
	v := ProvideValidator()

	t.Run("nil request (redirect check) is accepted", func(t *testing.T) {
		require.NoError(t, v.Validate("http://upstream/prom/123", nil))
	})

	tests := []struct {
		url     string
		refused bool
	}{
		{"http://grafana/api/datasources/uid/u/resources/api/v1/query", false},
		{"http://grafana/api/datasources/uid/u/resources/123/_mapping", false},
		{"http://grafana/api/datasources/uid/u/resources/.kibana/_mapping", false},
		{"http://grafana/api/datasources/proxy/uid/u/api/v1/query", false},
		{"http://grafana/api/datasources/uid/u/health", false},
		{"http://grafana/api/datasources/uid/u/resources/../456/api/v1/query", true},
		{"http://grafana/api/datasources/uid/u/resources/%2e%2e/456/api/v1/query", true},
		{"http://grafana/api/datasources/uid/u/resources/%252e%252e/456/api/v1/query", true},
		{"http://grafana/api/datasources/uid/u/resources/123%2f..%2f456/_mapping", true},
		{"http://grafana/api/datasources/proxy/uid/u/..%5c456/api/v1/query", true},
		{"http://grafana/api/datasources/proxy/uid/u/..;x/456/api/v1/query", true},
		// Review: an invalid escape elsewhere in the path must not hide a double-encoded "..".
		{"http://grafana/api/datasources/uid/u/resources/%252e%252e/456/api/v1/labels/%25zz", true},
		{"http://grafana/api/datasources/uid/u/resources/api/v1/label/job/values/100%25", false},
	}
	for _, tc := range tests {
		t.Run(tc.url, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, tc.url, nil)
			require.NoError(t, err)
			err = v.Validate("http://upstream/prom/123", req)
			if tc.refused {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// LOGZ.IO GRAFANA CHANGE :: End
