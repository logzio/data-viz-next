// LOGZ.IO GRAFANA CHANGE :: APPZ-4168 - shared secret on the proxy login
package setting

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAuthProxyLogzioSecret(t *testing.T) {
	t.Run("empty and not required by default", func(t *testing.T) {
		cfg := NewCfg()
		require.NoError(t, cfg.Load(CommandLineArgs{HomePath: "../../"}))
		require.Empty(t, cfg.AuthProxyLogzioSecret)
		require.False(t, cfg.AuthProxyLogzioSecretRequired)
	})

	t.Run("required set from GF_AUTH_PROXY_LOGZIO_PROXY_SECRET_REQUIRED", func(t *testing.T) {
		t.Setenv("GF_AUTH_PROXY_LOGZIO_PROXY_SECRET_REQUIRED", "true")
		cfg := NewCfg()
		require.NoError(t, cfg.Load(CommandLineArgs{HomePath: "../../"}))
		require.True(t, cfg.AuthProxyLogzioSecretRequired)
	})

	// The key is declared in defaults.ini, so the env override applies.
	t.Run("set from GF_AUTH_PROXY_LOGZIO_PROXY_SECRET", func(t *testing.T) {
		t.Setenv("GF_AUTH_PROXY_LOGZIO_PROXY_SECRET", "s3cr3t-value")
		cfg := NewCfg()
		require.NoError(t, cfg.Load(CommandLineArgs{HomePath: "../../"}))
		require.Equal(t, "s3cr3t-value", cfg.AuthProxyLogzioSecret)
	})

	// Grafana logs the applied env overrides at startup; the value must be redacted there.
	t.Run("redacted in the startup log", func(t *testing.T) {
		require.Equal(t, RedactedPassword, RedactedValue("GF_AUTH_PROXY_LOGZIO_PROXY_SECRET", "s3cr3t-value"))
	})
}

// LOGZ.IO GRAFANA CHANGE :: End
