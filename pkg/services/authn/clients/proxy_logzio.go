// LOGZ.IO GRAFANA CHANGE :: APPZ-4168 - shared secret on the proxy login
package clients

import (
	"crypto/sha256"
	"crypto/subtle"

	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/errutil"
)

// LogzioProxySecretHeader carries the shared secret that grafana-gateway sends with the auth proxy header.
// Anyone can compute the login in the auth proxy header, so the login alone must not be trusted.
const LogzioProxySecretHeader = setting.AuthProxyLogzioSecretHeader

var errInvalidLogzioProxySecret = errutil.Unauthorized("auth-proxy.invalid-secret")

// hasLogzioProxySecret reports whether the request may use the proxy login. Until logzio_proxy_secret_required
// is on, every request may (rollout: the gateway starts sending the header first). Once it is on, only a request
// whose header holds the configured secret may; with no secret configured, none may. The values are hashed
// first, so the comparison takes the same time whatever their lengths.
func (c *Proxy) hasLogzioProxySecret(r *authn.Request) bool {
	if !c.cfg.AuthProxyLogzioSecretRequired {
		return true
	}
	secret := c.cfg.AuthProxyLogzioSecret
	if secret == "" || r.HTTPRequest == nil {
		return false
	}
	got := sha256.Sum256([]byte(r.HTTPRequest.Header.Get(LogzioProxySecretHeader)))
	want := sha256.Sum256([]byte(secret))
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

// LOGZ.IO GRAFANA CHANGE :: End
