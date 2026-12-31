// LOGZ.IO GRAFANA CHANGE :: APPZ-4168 - never forward the auth proxy shared secret
package contexthandler_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/contexthandler"
	"github.com/grafana/grafana/pkg/setting"
)

func TestWithAuthHTTPHeaders_LogzioProxySecret(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		cfg := setting.NewCfg()
		cfg.AuthProxyEnabled = enabled
		cfg.AuthProxyHeaderName = "X-Logz-Grafana-Token"

		list := contexthandler.AuthHTTPHeaderListFromContext(contexthandler.WithAuthHTTPHeaders(context.Background(), cfg))
		require.NotNil(t, list)
		assert.Contains(t, list.Items, "X-Logz-Grafana-Proxy-Secret", "auth proxy enabled=%v", enabled)
	}
}

// LOGZ.IO GRAFANA CHANGE :: End
