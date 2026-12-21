// LOGZ.IO GRAFANA CHANGE :: Shared dialer for contact point clients
// Webhooks dial through the dialer that the contact point clients share, so its destination policy applies to
// them too. The exact URLs in [unified_alerting] logzio_webhook_dial_exempt_urls keep the plain transport.

package notifications

import (
	"errors"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/grafana/alerting/receivers"

	"github.com/grafana/grafana/pkg/infra/log"
)

var logzioWebhookTransport = newLogzioTransport(netTransport)

type logzioTransport struct {
	shared     http.RoundTripper
	exempt     http.RoundTripper
	exemptURLs atomic.Pointer[map[string]struct{}]
	log        log.Logger
}

func newLogzioTransport(base *http.Transport) *logzioTransport {
	shared := base.Clone()
	shared.Dial = nil
	shared.DialContext = receivers.SharedDialContext(30 * time.Second)
	return &logzioTransport{shared: shared, exempt: base, log: log.New("notifications.webhook.transport")}
}

// setDialExemptURLs replaces the list of exact URLs that keep the plain transport.
func (t *logzioTransport) setDialExemptURLs(rawURLs []string) {
	exemptURLs := make(map[string]struct{}, len(rawURLs))
	for _, rawURL := range rawURLs {
		parsed, err := url.Parse(rawURL)
		if err != nil || parsed.Host == "" {
			t.log.Error("Ignoring invalid dial exempt webhook URL", "url", rawURL)
			continue
		}
		exemptURLs[parsed.String()] = struct{}{}
	}
	t.exemptURLs.Store(&exemptURLs)
}

func (t *logzioTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// A redirect hop is never exempt, whether it leads to an exempt URL or away from one.
	if req.Response == nil && t.isDialExempt(req.URL) {
		return t.exempt.RoundTrip(req)
	}
	resp, err := t.shared.RoundTrip(req)
	if errors.Is(err, receivers.ErrDestinationNotAllowed) {
		t.log.Warn("Webhook destination is not allowed", "host", req.URL.Host, "redirected", req.Response != nil)
	}
	return resp, err
}

func (t *logzioTransport) isDialExempt(requestURL *url.URL) bool {
	exemptURLs := t.exemptURLs.Load()
	if exemptURLs == nil {
		return false
	}
	_, ok := (*exemptURLs)[requestURL.String()]
	return ok
}
