// LOGZ.IO GRAFANA CHANGE :: APPZ-4235 - refuse data source paths that leave the data source's address
package elasticsearch

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/instancemgmt"
	"github.com/stretchr/testify/require"

	es "github.com/grafana/grafana/pkg/tsdb/elasticsearch/client"
)

type dotSegmentInstanceManager struct{ ds es.DatasourceInfo }

func (m *dotSegmentInstanceManager) Get(context.Context, backend.PluginContext) (instancemgmt.Instance, error) {
	return m.ds, nil
}

func (m *dotSegmentInstanceManager) Do(context.Context, backend.PluginContext, instancemgmt.InstanceCallbackFunc) error {
	return nil
}

type dotSegmentTransport struct{ paths []string }

func (rt *dotSegmentTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.paths = append(rt.paths, req.URL.Path)
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
}

type nopSender struct{}

func (nopSender) Send(*backend.CallResourceResponse) error { return nil }

func TestCreateElasticsearchURL_DotSegments(t *testing.T) {
	ds := &es.DatasourceInfo{URL: "http://query-service/query/elasticsearch"}
	_, err := createElasticsearchURL(&backend.CallResourceRequest{Path: "123/../456/_mapping"}, ds)
	require.Error(t, err)
	u, err := createElasticsearchURL(&backend.CallResourceRequest{Path: "123/_mapping"}, ds)
	require.NoError(t, err)
	require.Equal(t, "/query/elasticsearch/123/_mapping", u.Path)
}

func TestCallResource_DotSegments(t *testing.T) {
	for _, p := range []string{"123/../456/_mapping", "123/%2e%2e/456/_mapping"} {
		t.Run(p, func(t *testing.T) {
			rt := &dotSegmentTransport{}
			svc := &Service{im: &dotSegmentInstanceManager{ds: es.DatasourceInfo{
				URL: "http://query-service/query/elasticsearch", Database: "123", HTTPClient: &http.Client{Transport: rt},
			}}}
			err := svc.CallResource(context.Background(), &backend.CallResourceRequest{Method: http.MethodGet, Path: p}, nopSender{})
			require.Error(t, err)
			require.Empty(t, rt.paths, "a refused path must not reach the data source")
		})
	}
}

// LOGZ.IO GRAFANA CHANGE :: End
