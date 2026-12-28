// LOGZ.IO GRAFANA CHANGE :: APPZ-4199 - log header names, never values
package models

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

const testSessionToken = "test_session_token_1"

func TestLoggableHeaderNames(t *testing.T) {
	t.Run("http.Header from GetDatasourceQueryHeaders", func(t *testing.T) {
		incoming := http.Header{}
		incoming.Set("X-Logz-Query-Context", `{"sessionToken":"`+testSessionToken+`","username":"user@example.com"}`)
		incoming.Set(LogzioRequestIdHeaderName, "req-1")
		headers := (&LogzIoHeaders{RequestHeaders: incoming}).GetDatasourceQueryHeaders(http.Header{"Content-Type": {"application/json"}})
		require.Contains(t, headers.Get("User-Context"), testSessionToken)

		names := LoggableHeaderNames(headers)

		require.Equal(t, []string{"Content-Type", "Logziorequestid", "User-Context", "X-Request-Id"}, names)
		require.NotContains(t, fmt.Sprint(names), testSessionToken)
	})

	t.Run("map[string]string", func(t *testing.T) {
		names := LoggableHeaderNames(map[string]string{"User-Context": testSessionToken, "Authorization": "Bearer x"})
		require.Equal(t, []string{"Authorization", "User-Context"}, names)
	})

	t.Run("nil", func(t *testing.T) {
		require.Empty(t, LoggableHeaderNames(http.Header(nil)))
	})
}

// LOGZ.IO GRAFANA CHANGE :: End
