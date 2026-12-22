// LOGZ.IO GRAFANA CHANGE :: Shared dialer for contact point clients

package notifications

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/grafana/alerting/receivers"
	"github.com/stretchr/testify/require"
)

func TestLogzioTransport(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	transport := newLogzioTransport(&http.Transport{})
	transport.setDialExemptURLs([]string{server.URL + "/notify", server.URL + "/redirect", "not a url"})
	client := &http.Client{Transport: transport}

	t.Run("an exempt URL keeps the plain transport", func(t *testing.T) {
		resp, err := client.Post(server.URL+"/notify", "application/json", nil)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("the exemption is for the exact URL, not its host", func(t *testing.T) {
		for _, path := range []string{"/other", "/notify/", "/notify?x=1", "/notify/../other"} {
			_, err := client.Post(server.URL+path, "application/json", nil) //nolint:bodyclose
			require.ErrorIs(t, err, receivers.ErrDestinationNotAllowed, path)
		}
	})

	t.Run("a redirect from an exempt URL is not exempt", func(t *testing.T) {
		_, err := client.Post(server.URL+"/redirect", "application/json", nil) //nolint:bodyclose
		require.ErrorIs(t, err, receivers.ErrDestinationNotAllowed)
	})

	t.Run("nothing is exempt by default", func(t *testing.T) {
		_, err := (&http.Client{Transport: newLogzioTransport(&http.Transport{})}).Get(server.URL + "/notify") //nolint:bodyclose
		require.ErrorIs(t, err, receivers.ErrDestinationNotAllowed)
	})
}
