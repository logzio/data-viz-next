// LOGZ.IO GRAFANA CHANGE :: APPZ-4201 - permit _mapping only for the index of the data source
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

func TestValidateResourcePath(t *testing.T) {
	static := &es.DatasourceInfo{Database: "123"}
	daily := &es.DatasourceInfo{Database: "[logs-]YYYY.MM.DD", Interval: "Daily"}

	tt := []struct {
		name    string
		ds      *es.DatasourceInfo
		path    string
		allowed bool
	}{
		{name: "empty path", ds: static, path: "", allowed: true},
		{name: "_msearch", ds: static, path: "_msearch", allowed: true},
		{name: "root _mapping", ds: static, path: "_mapping", allowed: true},
		{name: "root /_mapping", ds: static, path: "/_mapping", allowed: true},
		{name: "index of the data source", ds: static, path: "123/_mapping", allowed: true},
		{name: "index of the data source with leading slash", ds: static, path: "/123/_mapping", allowed: true},
		{name: "index of a different account", ds: static, path: "456/_mapping", allowed: false},
		{name: "path traversal to a different account", ds: static, path: "123/../456/_mapping", allowed: false},
		{name: "wildcard index", ds: static, path: "*/_mapping", allowed: false},
		{name: "comma list with a different account", ds: static, path: "123,456/_mapping", allowed: false},
		{name: "other endpoint", ds: static, path: "456/_search", allowed: false},
		{name: "other root endpoint", ds: static, path: "_cat/indices", allowed: false},
		{name: "daily index of the data source", ds: daily, path: "logs-2026.12.28/_mapping", allowed: true},
		{name: "daily index with other prefix", ds: daily, path: "other-2026.12.28/_mapping", allowed: false},
		{name: "daily index with traversal", ds: daily, path: "logs-2026.12.28/../456/_mapping", allowed: false},
		// Review: data sources whose configured index has a wildcard keep their field lookup.
		{name: "wildcard index equal to the configured one", ds: &es.DatasourceInfo{Database: "logs-*"}, path: "logs-*/_mapping", allowed: true},
		{name: "other index on a wildcard data source", ds: &es.DatasourceInfo{Database: "logs-*"}, path: "logs-x/_mapping", allowed: false},
		{name: "wildcard on a data source without one", ds: static, path: "12*/_mapping", allowed: false},
		{name: "daily index whose literal part has a wildcard", ds: &es.DatasourceInfo{Database: "[logs-*-]YYYY.MM.DD", Interval: "Daily"}, path: "logs-*-2026.12.28/_mapping", allowed: true},
		{name: "daily wildcard literal does not match other text", ds: &es.DatasourceInfo{Database: "[logs-*-]YYYY.MM.DD", Interval: "Daily"}, path: "logs-abc-2026.12.28/_mapping", allowed: false},
		// Review: the frontend removes a trailing slash from the configured index.
		{name: "configured index with a trailing slash", ds: &es.DatasourceInfo{Database: "123/"}, path: "123/_mapping", allowed: true},
		{name: "trailing slash on the configured index does not open other indices", ds: &es.DatasourceInfo{Database: "123/"}, path: "456/_mapping", allowed: false},
	}

	for _, test := range tt {
		t.Run(test.name, func(t *testing.T) {
			err := validateResourcePath(test.path, test.ds)
			if test.allowed {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

type resourceFakeInstanceManager struct {
	ds es.DatasourceInfo
}

func (m *resourceFakeInstanceManager) Get(_ context.Context, _ backend.PluginContext) (instancemgmt.Instance, error) {
	return m.ds, nil
}

func (m *resourceFakeInstanceManager) Do(_ context.Context, _ backend.PluginContext, _ instancemgmt.InstanceCallbackFunc) error {
	return nil
}

type recordingRoundTripper struct {
	paths []string
}

func (rt *recordingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.paths = append(rt.paths, req.URL.Path)
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(`{}`)),
	}, nil
}

type recordingSender struct {
	res *backend.CallResourceResponse
}

func (s *recordingSender) Send(res *backend.CallResourceResponse) error {
	s.res = res
	return nil
}

func TestCallResourceMappingIndex(t *testing.T) {
	tt := []struct {
		name     string
		path     string
		allowed  bool
		sentPath string
	}{
		{name: "index of a different account is refused", path: "456/_mapping", allowed: false},
		{name: "index of the data source is permitted", path: "123/_mapping", allowed: true, sentPath: "/123/_mapping"},
		{name: "_msearch is permitted", path: "_msearch", allowed: true, sentPath: "/_msearch"},
		{name: "root _mapping is permitted", path: "_mapping", allowed: true, sentPath: "/_mapping"},
		{name: "empty path is permitted", path: "", allowed: true, sentPath: "/"},
	}

	for _, test := range tt {
		t.Run(test.name, func(t *testing.T) {
			rt := &recordingRoundTripper{}
			svc := &Service{im: &resourceFakeInstanceManager{ds: es.DatasourceInfo{
				URL:        "http://localhost:9200/",
				Database:   "123",
				HTTPClient: &http.Client{Transport: rt},
			}}}

			sender := &recordingSender{}
			err := svc.CallResource(context.Background(), &backend.CallResourceRequest{Method: http.MethodGet, Path: test.path}, sender)
			sent := sender.res
			if !test.allowed {
				require.Error(t, err)
				require.Empty(t, rt.paths, "a refused path must not reach Elasticsearch")
				require.Nil(t, sent)
				return
			}

			require.NoError(t, err)
			require.Equal(t, []string{test.sentPath}, rt.paths)
			require.NotNil(t, sent)
			require.Equal(t, http.StatusOK, sent.Status)
		})
	}
}

// LOGZ.IO GRAFANA CHANGE :: End
