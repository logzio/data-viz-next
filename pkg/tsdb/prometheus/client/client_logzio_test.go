// LOGZ.IO GRAFANA CHANGE :: APPZ-4235 - refuse data source paths that leave the data source's address
package client

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/stretchr/testify/require"
)

type recordingDoer struct{ paths []string }

func (d *recordingDoer) Do(req *http.Request) (*http.Response, error) {
	d.paths = append(d.paths, req.URL.Path)
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}")), Header: http.Header{}}, nil
}

func TestClient_DotSegments(t *testing.T) {
	const base = "http://m3-query-service/prometheus/123"

	t.Run("normal endpoint stays under the data source path", func(t *testing.T) {
		u, err := NewClient(&recordingDoer{}, http.MethodGet, base).createUrl("api/v1/query", nil)
		require.NoError(t, err)
		require.Equal(t, "/prometheus/123/api/v1/query", u.Path)
	})

	for _, endpoint := range []string{"../456/api/v1/query", "api/../../456/api/v1/query", "%2e%2e/456/api/v1/query", `..\456`} {
		t.Run("refused: "+endpoint, func(t *testing.T) {
			_, err := NewClient(&recordingDoer{}, http.MethodGet, base).createUrl(endpoint, nil)
			require.Error(t, err)
		})
	}

	t.Run("resource request with .. never reaches the data source", func(t *testing.T) {
		d := &recordingDoer{}
		_, err := NewClient(d, http.MethodGet, base).QueryResource(context.Background(), &backend.CallResourceRequest{Method: http.MethodGet, Path: "../456/api/v1/labels"})
		require.Error(t, err)
		require.Empty(t, d.paths)
	})
}

// LOGZ.IO GRAFANA CHANGE :: End
