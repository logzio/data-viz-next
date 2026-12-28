// LOGZ.IO GRAFANA CHANGE :: APPZ-4199 - log header names, never values
package es

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/models"
)

// recordingLogger keeps every log entry as text. It sits behind a ConcreteLogger,
// so entries written through logger.New(...) are recorded too.
type recordingLogger struct {
	mu      sync.Mutex
	entries []string
}

func (r *recordingLogger) Log(keyvals ...any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = append(r.entries, fmt.Sprint(keyvals...))
	return nil
}

func TestClient_DoesNotLogUserContext(t *testing.T) {
	const sessionToken = "test_session_token_1"

	var received *http.Request
	ts := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		received = r
		rw.Header().Set("Content-Type", "application/x-ndjson")
		_, err := rw.Write([]byte(`{"responses":[{"hits":{"hits":[],"max_score":0,"total":{"value":0,"relation":"eq"}},"status":200}]}`))
		require.NoError(t, err)
	}))
	t.Cleanup(ts.Close)

	incoming := http.Header{}
	incoming.Set("X-Logz-Query-Context", `{"sessionToken":"`+sessionToken+`","username":"user@example.com"}`)
	incoming.Set(models.LogzioRequestIdHeaderName, "req-1")
	ctx := models.WithLogzHeaders(context.Background(), incoming)

	recorder := &recordingLogger{}
	logger := log.NewNopLogger()
	logger.Swap(recorder)

	ds := DatasourceInfo{
		URL:                        ts.URL,
		HTTPClient:                 ts.Client(),
		Database:                   "[metrics-]YYYY.MM.DD",
		ConfiguredFields:           ConfiguredFields{TimeField: "testtime"},
		Interval:                   "Daily",
		MaxConcurrentShardRequests: 6,
	}
	timeRange := backend.TimeRange{
		From: time.Date(2018, 5, 15, 17, 50, 0, 0, time.UTC),
		To:   time.Date(2018, 5, 15, 17, 55, 0, 0, time.UTC),
	}

	c, err := NewClient(ctx, &ds, timeRange, logger, tracing.InitializeTracerForTest())
	require.NoError(t, err)

	ms, err := createMultisearchForTest(t, c)
	require.NoError(t, err)
	_, err = c.ExecuteMultisearch(ms)
	require.NoError(t, err)

	// The header is still sent to the data source.
	require.NotNil(t, received)
	require.Contains(t, received.Header.Get("User-Context"), sessionToken)

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	var requestDetails string
	for _, entry := range recorder.entries {
		require.NotContains(t, entry, sessionToken)
		if strings.Contains(entry, "request details") {
			requestDetails = entry
		}
	}
	require.NotEmpty(t, requestDetails, "the request details entry must still be logged")
	require.Contains(t, requestDetails, "User-Context")
	require.Contains(t, requestDetails, "req-1")
}

// LOGZ.IO GRAFANA CHANGE :: End
