// LOGZ.IO GRAFANA CHANGE :: APPZ-4168 - never forward the auth proxy shared secret
package proxyutil

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/contexthandler"
	"github.com/grafana/grafana/pkg/setting"
)

// The data source and app proxies forward through wrapDirector; the secret must not reach the upstream.
func TestWrapDirector_StripsLogzioProxySecret(t *testing.T) {
	cfg := setting.NewCfg()
	cfg.AuthProxyEnabled = true
	cfg.AuthProxyHeaderName = "X-Logz-Grafana-Token"

	req, err := http.NewRequestWithContext(contexthandler.WithAuthHTTPHeaders(context.Background(), cfg), http.MethodGet, "http://upstream.example.com/api", nil)
	require.NoError(t, err)
	req.Header.Set("X-Logz-Grafana-Proxy-Secret", "s3cr3t-value")
	req.Header.Set("X-Logz-Grafana-Token", "login")
	req.Header.Set("X-Other", "kept")

	wrapDirector(func(*http.Request) {})(req)

	require.Empty(t, req.Header.Get("X-Logz-Grafana-Proxy-Secret"))
	require.Empty(t, req.Header.Get("X-Logz-Grafana-Token"))
	require.Equal(t, "kept", req.Header.Get("X-Other"))
}

// LOGZ.IO GRAFANA CHANGE :: End
