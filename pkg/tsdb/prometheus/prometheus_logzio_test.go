// LOGZ.IO GRAFANA CHANGE :: DEV-43889 - Add headers for logzio datasources support
package prometheus

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/datasource"
	"github.com/stretchr/testify/require"
)

func TestCallResource_SendsUserContext(t *testing.T) {
	const userContext = `{"accountId":1,"username":"user@example.com","userFullName":"Test Üser"}`

	callResource := func(t *testing.T, method, path string, headers map[string][]string) http.Header {
		t.Helper()

		f := &fakeHTTPClientProvider{}
		service := &Service{
			im: datasource.NewInstanceManager(newInstanceSettings(getMockPromTestSDKProvider(f), backend.NewLoggerWith("logger", "test"))),
		}
		err := service.CallResource(context.Background(), &backend.CallResourceRequest{
			PluginContext: backend.PluginContext{
				PluginID: "prometheus",
				DataSourceInstanceSettings: &backend.DataSourceInstanceSettings{
					Type:     "prometheus",
					URL:      "http://localhost:9090",
					JSONData: []byte("{}"),
				},
			},
			Path:    path,
			Method:  method,
			URL:     path,
			Headers: headers,
		}, &fakeSender{})
		require.NoError(t, err)
		require.NotNil(t, f.Roundtripper.Req)

		return f.Roundtripper.Req.Header
	}

	for _, tc := range []struct {
		name   string
		method string
		path   string
	}{
		{name: "series", method: http.MethodPost, path: "api/v1/series"},
		{name: "labels", method: http.MethodPost, path: "api/v1/labels"},
		{name: "label values", method: http.MethodGet, path: "api/v1/label/job/values"},
		{name: "instant query", method: http.MethodPost, path: "api/v1/query"},
		{name: "version detection", method: http.MethodGet, path: "version-detect"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := map[string][]string{
				"X-Logz-Query-Context": {url.PathEscape(userContext)},
				"X-Request-Id":         {"req-1"},
			}
			sent := callResource(t, tc.method, tc.path, headers)

			require.Equal(t, userContext, sent.Get("User-Context"))
			require.Equal(t, "req-1", sent.Get("logzIoRequestId"))
			require.Equal(t, "GRAFANA", sent.Get("Query-Source"))
			require.NotContains(t, headers, "X-Logz-Query-Context")
		})
	}

	t.Run("sends no user context when the request has none", func(t *testing.T) {
		sent := callResource(t, http.MethodPost, "api/v1/series", nil)

		require.NotContains(t, sent, "User-Context")
		require.Equal(t, "GRAFANA", sent.Get("Query-Source"))
	})
}
